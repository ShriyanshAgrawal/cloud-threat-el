"""Scan orchestrator — runs all registered checks across configured regions."""
from __future__ import annotations

import importlib
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import List, Optional
from uuid import uuid4

import boto3
from botocore.exceptions import ClientError

from mscan.core.config import settings
from mscan.core.models import CheckResult, ScanSummary, Status
from mscan.core.registry import CheckContext, registry
from mscan.core.session import get_scanner_session

_CHECK_MODULES = [
    "mscan.checks.s3",
    "mscan.checks.iam",
    "mscan.checks.ec2",
    "mscan.checks.vpc",
    "mscan.checks.rds",
    "mscan.checks.cloudtrail",
]


def _load_checks() -> None:
    for mod in _CHECK_MODULES:
        try:
            importlib.import_module(mod)
        except ImportError as exc:
            print(f"[mscan] WARNING: could not import {mod}: {exc}")


def _resolve_regions(requested: Optional[List[str]], session: boto3.Session) -> List[str]:
    if requested:
        return requested
    configured = settings.region_list
    if configured:
        return list(configured)
    try:
        ec2 = session.client("ec2", region_name="us-east-1")
        resp = ec2.describe_regions(
            Filters=[{"Name": "opt-in-status",
                       "Values": ["opt-in-not-required", "opted-in"]}]
        )
        return [r["RegionName"] for r in resp["Regions"]]
    except ClientError:
        return ["us-east-1"]


def _run_region(region: str, services: Optional[List[str]],
                scan_id: str, session: boto3.Session) -> List[CheckResult]:
    metas = registry.list_checks(services=services, scope="regional")
    ctx = CheckContext(session=session, region=region)
    results: List[CheckResult] = []
    for meta in metas:
        results.extend(registry.run_check(meta, ctx, scan_id))
    return results


def run_scan(services: Optional[List[str]] = None,
             regions: Optional[List[str]] = None,
             max_workers: int = 8) -> ScanSummary:
    """
    Execute all registered checks and persist results.
    Returns a ScanSummary with counts and timing.
    """
    _load_checks()

    scan_id = str(uuid4())
    session = get_scanner_session()
    t_start = time.perf_counter()

    resolved = _resolve_regions(regions, session)
    all_results: List[CheckResult] = []

    # Regional checks — parallel
    workers = min(max_workers, max(len(resolved), 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_run_region, r, services, scan_id, session): r
            for r in resolved
        }
        for future in as_completed(futures):
            try:
                all_results.extend(future.result())
            except Exception as exc:  # noqa: BLE001
                print(f"[mscan] Region future raised: {exc}")

    # Global checks (IAM, etc.) — run once
    global_metas = registry.list_checks(services=services, scope="global")
    global_ctx = CheckContext(session=session, region="us-east-1")
    for meta in global_metas:
        all_results.extend(registry.run_check(meta, global_ctx, scan_id))

    duration = time.perf_counter() - t_start

    summary = ScanSummary(
        scan_id=scan_id,
        started_at=datetime.now(timezone.utc),
        ended_at=datetime.now(timezone.utc),
        services=services or sorted({r.service for r in all_results}),
        regions=resolved,
        total=len(all_results),
        passed=sum(1 for r in all_results if r.status == Status.PASS),
        failed=sum(1 for r in all_results if r.status == Status.FAIL),
        errors=sum(1 for r in all_results if r.status == Status.ERROR),
        na=sum(1 for r in all_results if r.status == Status.NA),
        duration_s=round(duration, 2),
    )

    from mscan.db.repo import save_results, save_scan, save_score
    save_scan(summary)
    save_results(all_results, scan_id)

    from mscan.scoring.posture import compute_posture_score
    score_result = compute_posture_score(all_results)
    save_score(scan_id, score_result["posture_score"], score_result.get("breakdown"))

    return summary

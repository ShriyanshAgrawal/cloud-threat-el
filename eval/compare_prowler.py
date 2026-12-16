"""Compare mscan findings with a saved Prowler JSON report from the same account.

    python -m eval.compare_prowler --prowler eval/prowler_output/<file>.json
        [--scan-id ID] [--prowler-seconds N] [--our-seconds N] [--check-map FILE]

Prowler is run by hand (see docs/EVALUATION.md); this script never calls AWS.

Two Prowler layouts are understood: OCSF-style (``status_code``, ``finding_info``,
``metadata.event_code``, ``resources``, ``cloud.region``) and legacy (``CheckID``,
``Status``, ``ServiceName``, ``ResourceId``/``ResourceArn``, ``Region``). The detected
layout is logged and saved in the result. A file in any other layout is rejected with
an error; nothing is guessed. The default comparison is by resource: a resource counts for a tool
when that tool reports at least one FAIL on it. That is coarse, so supply
``--check-map`` (``{"s3.versioning": ["<prowler check id>", ...]}``) for a
check-level comparison too.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

from mscan.core.config import settings

log = logging.getLogger(__name__)

PROWLER_DIR = Path("eval/prowler_output")
Key = tuple[str, str]  # (service, normalised resource key)


def normalise_resource(value: str) -> str:
    """Reduce an ARN or id to the short identifier both tools can agree on."""
    value = (value or "").strip()
    if value.startswith("arn:"):
        parts = value.split(":", 5)
        value = parts[5] if len(parts) == 6 else value
    return value.rsplit("/", 1)[-1]


def _first(*values: Any) -> Any:
    return next((v for v in values if v), "")


class ProwlerSchemaError(ValueError):
    """The file is not a Prowler layout this parser knows."""


SERVICE_ALIASES = {"vpc": "ec2"}
OCSF = "ocsf"
LEGACY = "legacy"
# Keys that identify each layout. Only these are relied on; nothing else is guessed.
OCSF_KEYS = ("status_code", "finding_info", "metadata", "resources")
LEGACY_REQUIRED = ("CheckID", "Status")


def detect_schema(item: Any) -> str | None:
    """Classify one finding as OCSF-style, legacy, or neither."""
    if not isinstance(item, dict):
        return None
    if "status_code" in item and (
        "finding_info" in item or "metadata" in item or "resources" in item
    ):
        return OCSF
    if all(k in item for k in LEGACY_REQUIRED):
        return LEGACY
    return None


def _arn_service(value: str) -> str:
    """Service part of an ARN (arn:aws:<service>:...), or empty if not an ARN."""
    parts = value.split(":")
    return parts[2] if value.startswith("arn:") and len(parts) > 2 else ""


def _ocsf_row(item: dict) -> dict:
    resource = (item.get("resources") or [{}])[0] or {}
    uid = str(resource.get("uid") or "")
    ident = _first(uid, resource.get("name"))
    check_id = (item.get("metadata") or {}).get("event_code", "")
    # Service comes from the ARN, then the resource group, then the check id prefix.
    service = (
        _arn_service(uid)
        or (resource.get("group") or {}).get("name")
        or str(check_id).split("_", 1)[0]
    )
    return {
        "check_id": check_id,
        "service": str(service).lower(),
        "resource": normalise_resource(str(ident)),
        "status": str(item.get("status_code", "")).upper(),
        "region": (item.get("cloud") or {}).get("region") or resource.get("region"),
    }


def _legacy_row(item: dict) -> dict:
    arn = str(item.get("ResourceArn") or "")
    return {
        "check_id": item.get("CheckID", ""),
        "service": str(item.get("ServiceName") or _arn_service(arn)).lower(),
        "resource": normalise_resource(str(_first(arn, item.get("ResourceId")))),
        "status": str(item.get("Status", "")).upper(),
        "region": item.get("Region"),
    }


def load_prowler_with_schema(path: Path) -> tuple[str, list[dict]]:
    """Parse a Prowler JSON file. Returns (schema, rows).

    Raises ProwlerSchemaError for anything that is not a list of findings in the
    OCSF-style or legacy layout, or for a file that mixes the two.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and detect_schema(data):
        data = [data]  # a file holding a single finding
    if not isinstance(data, list):
        raise ProwlerSchemaError(
            f"{path}: expected a JSON list of findings, found "
            f"{type(data).__name__}"
            + (f" with keys {sorted(data)[:8]}" if isinstance(data, dict) else "")
        )
    if not data:
        log.warning("%s contains no findings", path)
        return "empty", []
    schemas = {detect_schema(item) for item in data}
    if None in schemas:
        bad = next(i for i in data if detect_schema(i) is None)
        keys = sorted(bad) if isinstance(bad, dict) else type(bad).__name__
        raise ProwlerSchemaError(
            f"{path}: unrecognised Prowler schema. Expected OCSF-style keys "
            f"({', '.join(OCSF_KEYS)}) or legacy keys ({', '.join(LEGACY_REQUIRED)}); "
            f"first unrecognised entry has: {keys}"
        )
    if len(schemas) > 1:
        raise ProwlerSchemaError(f"{path}: mixes OCSF-style and legacy findings")
    schema = schemas.pop()
    build = _ocsf_row if schema == OCSF else _legacy_row
    rows = [build(item) for item in data]
    log.info("Detected Prowler schema '%s' (%d findings) in %s", schema, len(rows), path)
    return schema, rows


def load_prowler(path: Path) -> list[dict]:
    """Return normalised Prowler rows: check_id, service, resource, status, region."""
    return load_prowler_with_schema(path)[1]


def _fail_keys(rows: list[dict]) -> set[Key]:
    return {(r["service"], r["resource"]) for r in rows if r["status"] == "FAIL"}


def compare(
    ours: list[dict], prowler: list[dict], check_map: dict[str, list[str]] | None = None
) -> dict:
    """Compare two lists of {check_id, service, resource, status} rows."""
    # Prowler's vpc checks report EC2 ARNs, and mscan's vpc service is EC2 resources.
    ours = [{**r, "service": SERVICE_ALIASES.get(r["service"], r["service"])} for r in ours]
    prowler = [
        {**r, "service": SERVICE_ALIASES.get(r["service"], r["service"])}
        for r in prowler
    ]
    shared = {r["service"] for r in ours} & {r["service"] for r in prowler}
    ours = [r for r in ours if r["service"] in shared]
    prowler = [r for r in prowler if r["service"] in shared]
    a, b = _fail_keys(ours), _fail_keys(prowler)
    union = a | b

    def side(keys: set[Key]) -> list[dict]:
        return [{"service": s, "resource": r} for s, r in sorted(keys)]

    by_service = {}
    for service in sorted(shared):
        sa = {k for k in a if k[0] == service}
        sb = {k for k in b if k[0] == service}
        by_service[service] = {
            "mscan": len(sa),
            "prowler": len(sb),
            "overlap": len(sa & sb),
        }

    result = {
        "compared_services": sorted(shared),
        "mscan_failing_resources": len(a),
        "prowler_failing_resources": len(b),
        "overlap": len(a & b),
        "only_mscan": side(a - b),
        "only_prowler": side(b - a),
        "jaccard": round(len(a & b) / len(union), 4) if union else None,
        "by_service": by_service,
    }
    if check_map:
        pairs_ours = {
            (r["check_id"], r["resource"]) for r in ours if r["status"] == "FAIL"
        }
        pairs_prowler = {
            (r["check_id"], r["resource"]) for r in prowler if r["status"] == "FAIL"
        }
        overlap = unique_ours = 0
        for check_id, resource in pairs_ours:
            mapped = check_map.get(check_id, [])
            if any((p, resource) in pairs_prowler for p in mapped):
                overlap += 1
            elif mapped:
                unique_ours += 1
        result["check_level"] = {
            "mapped_checks": sorted(check_map),
            "overlap": overlap,
            "mscan_only": unique_ours,
        }
    return result


def _our_rows(scan_id: str | None) -> tuple[list[dict], str]:
    from mscan.db.repo import get_findings, list_scans

    if scan_id is None:
        scans = list_scans()
        if not scans:
            raise SystemExit("No mscan scans found. Run a scan first.")
        scan_id = scans[0].id
    rows = [
        {
            "check_id": f.check_id,
            "service": f.service,
            "resource": normalise_resource(f.resource_id),
            "status": f.status,
        }
        for f in get_findings(scan_id)
    ]
    return rows, scan_id


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--prowler", type=Path, help="Prowler JSON (default: newest file).")
    ap.add_argument("--scan-id", default=None, help="mscan scan (default: latest).")
    ap.add_argument("--prowler-seconds", type=float, help="Wall-clock time you measured.")
    ap.add_argument("--our-seconds", type=float, help="Default: benchmark.json mean.")
    ap.add_argument("--check-map", type=Path, help="JSON: mscan check -> Prowler checks.")
    ap.add_argument("--out-dir", type=Path, default=None)
    args = ap.parse_args(argv)

    source = args.prowler
    if source is None:
        candidates = sorted(PROWLER_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime)
        if not candidates:
            raise SystemExit(f"No Prowler JSON in {PROWLER_DIR}. See docs/EVALUATION.md.")
        source = candidates[-1]

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        schema, prowler_rows = load_prowler_with_schema(source)
    except ProwlerSchemaError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    ours, scan_id = _our_rows(args.scan_id)
    check_map = json.loads(args.check_map.read_text()) if args.check_map else None
    result = compare(ours, prowler_rows, check_map)
    result.update(
        {"scan_id": scan_id, "prowler_file": source.name, "prowler_schema": schema}
    )

    out = Path(args.out_dir or settings.results_dir)
    our_seconds = args.our_seconds
    bench = out / "benchmark.json"
    if our_seconds is None and bench.exists():
        our_seconds = (json.loads(bench.read_text()).get("scan") or {}).get("mean_s")
    result["scan_seconds"] = {"mscan": our_seconds, "prowler": args.prowler_seconds}

    out.mkdir(parents=True, exist_ok=True)
    (out / "prowler_comparison.json").write_text(json.dumps(result, indent=2))
    print(
        f"mscan {result['mscan_failing_resources']} | prowler "
        f"{result['prowler_failing_resources']} | overlap {result['overlap']} | "
        f"jaccard {result['jaccard']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

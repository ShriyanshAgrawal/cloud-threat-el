"""Offline end-to-end demo against a local moto server. Never touches real AWS.

    python demo/run_demo.py [--step] [--keep] [--record-fixtures] [--port 5001]

Starts ``moto.server`` on 127.0.0.1, seeds misconfigurations, scans, plans, shows the
approval and safety refusals, remediates, verifies, rolls back, tampers with the audit
log, evaluates against ground truth, benchmarks and builds a report. State lives in
``demo/.run/`` (git-ignored). ``--record-fixtures`` also saves API responses to
``demo/fixtures/api.json`` so the dashboard can run with FIXTURE_DIR=demo/fixtures.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUN_DIR = ROOT / "demo" / ".run"
FIXTURES = ROOT / "demo" / "fixtures"
PROD_BUCKET = "prod-data-bucket"  # outside the allowed prefix on purpose


def configure_environment(port: int) -> str:
    """Point every AWS client at the local moto server. Must run before importing mscan."""
    endpoint = f"http://127.0.0.1:{port}"
    for name in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "REMEDIATOR_ROLE_ARN"):
        os.environ.pop(name, None)
    os.environ.update(
        {
            "DEMO_BACKEND": "moto",
            "MOTO_ENDPOINT_URL": endpoint,
            "AWS_ENDPOINT_URL": endpoint,
            "AWS_ACCESS_KEY_ID": "testing",
            "AWS_SECRET_ACCESS_KEY": "testing",
            "AWS_REGION": "us-east-1",
            "AWS_DEFAULT_REGION": "us-east-1",
            "REGIONS": "us-east-1",
            "ALLOWED_RESOURCE_PREFIXES": "mscan-demo-",
            "PROTECTED_RESOURCES": "",
            "DB_URL": f"sqlite:///{(RUN_DIR / 'demo.db').as_posix()}",
            "RESULTS_DIR": str(RUN_DIR / "results"),
            "FIXTURE_DIR": "",
        }
    )
    sys.path[:0] = [str(ROOT), str(ROOT / "backend")]
    return endpoint


def start_moto(port: int) -> subprocess.Popen:
    proc = subprocess.Popen(
        [sys.executable, "-m", "moto.server", "-H", "127.0.0.1", "-p", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}/moto-api/"
    for _ in range(60):
        if proc.poll() is not None:
            raise SystemExit("moto server exited early. Is moto[server] installed?")
        try:
            urllib.request.urlopen(url, timeout=1).close()
            return proc
        except OSError:
            time.sleep(0.5)
    proc.terminate()
    raise SystemExit(f"moto server did not become ready on port {port}")


class Demo:
    def __init__(self, step: bool) -> None:
        self.step = step
        self.n = 0

    def title(self, text: str) -> None:
        self.n += 1
        print(f"\n{'=' * 72}\n  STEP {self.n}: {text}\n{'=' * 72}")
        if self.step:
            input("  [Enter to run] ")

    @staticmethod
    def say(text: str) -> None:
        print(f"  {text}")


def find(findings, resource: str, check_id: str):
    for f in findings:
        name = (f.evidence or {}).get("resource_name") or f.resource_id
        if name == resource and f.check_id == check_id and f.status == "FAIL":
            return f
    raise SystemExit(f"demo error: no FAIL finding for {resource} / {check_id}")


def run(args: argparse.Namespace) -> None:
    import boto3
    from flask import Flask

    from eval import benchmark, evaluate
    from mscan.api.app import bp
    from mscan.audit import hashchain
    from mscan.audit.hashchain import verify_chain
    from mscan.core.errors import ApprovalError, SafetyError
    from mscan.core.orchestrator import run_scan
    from mscan.db import repo
    from mscan.db.models import AuditLog
    from mscan.reports import builder
    from mscan.remediation import snapshot
    from mscan.remediation.approvals import approve_plan
    from mscan.remediation.executor import execute_plan, rollback_plan
    from mscan.remediation.planner import create_plan
    from mscan.remediation.verifier import verify_plan
    from mscan.scoring.posture import explain_score
    from simulate import seed_misconfigs

    snapshot.SNAPSHOT_DIR = RUN_DIR / "snapshots"
    builder.REPORT_DIR = RUN_DIR / "reports"
    truth_path = RUN_DIR / "ground_truth.json"
    demo = Demo(args.step)
    repo.create_tables()

    demo.title("Seed misconfigurations (dry run first, then moto)")
    seed_misconfigs.plan()
    seed_misconfigs.seed(truth_path)
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket=PROD_BUCKET)
    demo.say(f"Also created '{PROD_BUCKET}' (no demo prefix) to prove the safety gate.")

    demo.title("Scan 1 and posture score BEFORE")
    scan1 = run_scan()
    before = explain_score(scan1.scan_id)["posture_score"]
    demo.say(f"{scan1.total} results: {scan1.failed} FAIL, {scan1.passed} PASS, "
             f"{scan1.errors} ERROR in {scan1.duration_s:.1f}s")
    demo.say(f"Posture score BEFORE: {before}")
    findings = repo.get_findings(scan1.scan_id)

    demo.title("Dry-run plans (no AWS writes)")
    wanted = [
        ("mscan-demo-public-bucket-1", "s3.public_access_block"),
        ("mscan-demo-public-bucket-1", "s3.versioning"),
        ("mscan-demo-open-sg-ssh", "ec2.sg_no_open_ssh"),
    ]
    plans = [create_plan(find(findings, r, c).id) for r, c in wanted]
    for plan in plans:
        demo.say(f"{plan.fixer_id} tier {plan.risk_tier} state {plan.state}")
        demo.say(f"  before: {json.dumps(plan.diff['before'])}")
        demo.say(f"  after : {json.dumps(plan.diff['after'])}")
        demo.say(f"  blast radius: {plan.blast_radius}")
        demo.say("  terraform:\n    " + (plan.terraform_patch or "").replace("\n", "\n    "))
    public_pab, versioning, ssh = plans

    demo.title("Safety gates refuse unsafe execution")
    try:
        execute_plan(public_pab.id, actor="demo")
        raise SystemExit("demo error: unapproved plan executed")
    except ApprovalError as exc:
        demo.say(f"REFUSED (no approval): {exc}")
    prod = create_plan(find(findings, PROD_BUCKET, "s3.public_access_block").id)
    approve_plan(prod.id, "alice", "demo: approval alone is not enough", True)
    try:
        execute_plan(prod.id, actor="demo")
        raise SystemExit("demo error: out-of-prefix plan executed")
    except SafetyError as exc:
        demo.say(f"REFUSED (prefix): {exc}")

    demo.title("Approve (named human) and execute")
    for plan in plans:
        approve_plan(plan.id, "alice", "demo approval", impact_acknowledged=True)
        done = execute_plan(plan.id, actor="demo")
        demo.say(f"{plan.fixer_id}: {done.state}, snapshot {done.snapshot_ref}")

    demo.title("Verify and scan 2 (score AFTER)")
    for plan in plans:
        verified = verify_plan(plan.id, actor="demo")
        demo.say(f"{plan.fixer_id}: {verified.state}")
    scan2 = run_scan()
    after = explain_score(scan2.scan_id)["posture_score"]
    demo.say(f"Posture score {before} -> {after} (delta {after - before:+.1f})")

    demo.title("Roll back one fix; the finding returns")
    rolled = rollback_plan(versioning.id, actor="demo", reason="demo rollback")
    demo.say(f"{versioning.fixer_id}: {rolled.state}")
    scan3 = run_scan()
    back = [
        f for f in repo.get_findings(scan3.scan_id, status="FAIL")
        if f.resource_id == "mscan-demo-public-bucket-1"
        and f.check_id == "s3.versioning"
    ]
    demo.say(f"s3.versioning on public-bucket-1 FAIL again: {bool(back)}")
    assert back, "rollback did not restore the misconfiguration"

    demo.title("Tamper with the audit log")
    demo.say(f"Chain before tampering, first broken id: {verify_chain()}")
    with repo._session() as s:
        row = s.query(AuditLog).filter(AuditLog.event_type == "RemediationPlan.PLANNED").first()
        original, row_id = dict(row.details), row.id
        row.details = {**original, "tampered": True}
        s.commit()
    broken = verify_chain()
    demo.say(f"After editing one row, first broken id: {broken}")
    assert broken == row_id, "tampering was not detected"
    with repo._session() as s:
        s.get(AuditLog, row_id).details = original
        s.commit()
    demo.say(f"After restoring it: {verify_chain()}")
    assert verify_chain() is None
    _ = hashchain  # imported for the module-level chain; kept explicit for readers

    demo.title("Evaluate against ground truth, benchmark, report")
    metrics = evaluate.evaluate(scan1.scan_id, truth_path, RUN_DIR / "results")
    for key in ("precision", "recall", "f1", "tp", "fp", "fn", "tn"):
        if key in metrics:
            demo.say(f"{key}: {metrics[key]}")
    for name, c in sorted(metrics.get("per_category", {}).items()):
        demo.say(f"  {name:<10} TP={c['tp']} FP={c['fp']} FN={c['fn']} TN={c['tn']}")
    for case in metrics.get("mismatches", []):
        demo.say(
            f"  MISMATCH {case['check_id']} {case['resource_id']}: "
            f"expected {case['expected']}, got {case['got']}"
        )
    benchmark.main(["--runs", "2", "--out-dir", str(RUN_DIR / "results")])
    demo.title("Drift: a change made outside the tool is detected")
    simulate_drift()
    report = builder.generate_report(scan2.scan_id, "html")
    demo.say(f"Report: {report}")
    try:
        demo.say(f"PDF   : {builder.generate_report(scan2.scan_id, 'pdf')}")
    except Exception as exc:  # reportlab is optional
        demo.say(f"PDF skipped: {exc}")

    if args.record_fixtures:
        record_fixtures(Flask, bp, repo, report)

    demo.title("Cleanup")
    seed_misconfigs.cleanup()
    boto3.client("s3", region_name="us-east-1").delete_bucket(Bucket=PROD_BUCKET)
    demo.say("Removed demo resources. Moto stops with this script.")


def simulate_drift(
    bucket: str = "mscan-demo-secure-bucket", create: bool = False
) -> None:
    """Make one real change in moto, then run the real drift trigger on an event.

    moto has no CloudTrail LookupEvents, so the *event* is simulated (and labelled as
    such). The rescan, the new failure and the audit entry are produced by the real code.
    """
    from datetime import UTC, datetime, timedelta

    import boto3

    from mscan.drift.trigger import process_events

    s3 = boto3.client("s3", region_name="us-east-1")
    if create:  # a protected bucket that is not part of the ground truth
        s3.create_bucket(Bucket=bucket)
        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
    s3.delete_public_access_block(
        Bucket=bucket
    )
    when = datetime.now(UTC) - timedelta(seconds=45)
    records = process_events(
        [
            {
                "event": "DeletePublicAccessBlock",
                "event_id": "demo-simulated-event-1",
                "username": "mallory",
                "event_time": when.isoformat(),
                "aws_region": "us-east-1",
                "request_parameters": {"bucketName": bucket},
            }
        ]
    )
    print(
        f"Drift demo: SIMULATED CloudTrail event on {bucket}; real rescan found "
        f"{len(records[0]['new_findings']) if records else 0} new failure(s)."
    )


def record_fixtures(flask_cls, bp, repo, report_path: str) -> None:
    app = flask_cls(__name__)
    app.register_blueprint(bp)
    client = app.test_client()
    paths = [
        "/api/health", "/api/scans", "/api/score/history", "/api/remediation/plans",
        "/api/audit", "/api/audit/verify", "/api/evaluation/latest",
        "/api/drift/events",
    ]
    for scan in repo.list_scans():
        paths += [
            f"/api/scans/{scan.id}",
            f"/api/scans/{scan.id}/findings",
            f"/api/score/{scan.id}/explain",
            f"/api/compliance/{scan.id}",
        ]
    recorded = {}
    for path in paths:
        response = client.get(path)
        if response.status_code == 200:
            recorded[path] = response.get_json()
    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / "api.json").write_text(json.dumps(recorded, indent=2))
    shutil.copyfile(report_path, FIXTURES / "sample_report.html")
    print(f"\n  Recorded {len(recorded)} responses -> {FIXTURES / 'api.json'}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--step", action="store_true", help="Pause before each step.")
    ap.add_argument("--keep", action="store_true", help="Keep demo/.run afterwards.")
    ap.add_argument("--record-fixtures", action="store_true")
    ap.add_argument("--port", type=int, default=5001)
    args = ap.parse_args(argv)

    if RUN_DIR.exists():
        shutil.rmtree(RUN_DIR)
    RUN_DIR.mkdir(parents=True)
    configure_environment(args.port)
    moto = start_moto(args.port)
    try:
        run(args)
    finally:
        moto.terminate()
        moto.wait(timeout=10)
        if not args.keep and not args.record_fixtures:
            shutil.rmtree(RUN_DIR, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

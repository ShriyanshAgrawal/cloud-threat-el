"""Live local demo backend: moto + seeded resources + the real Flask API.

    python demo/serve.py [--api-port 5000] [--moto-port 5002] [--no-seed]

Starts a local moto server, seeds the demo resources, runs a first scan and the
evaluation, then serves the API on http://127.0.0.1:5000. The dashboard
(`npm run dev` in frontend/) talks to it. Every start begins from a clean state.
Nothing here reaches AWS: all calls go to a loopback moto server.
"""

from __future__ import annotations

import argparse
import shutil
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_demo as rd  # noqa: E402  (same environment setup as the scripted demo)


def port_in_use(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def prepare(seed: bool) -> None:
    import boto3

    from eval import evaluate
    from mscan.core.orchestrator import run_scan
    from mscan.db import repo
    from mscan.remediation import snapshot
    from mscan.reports import builder
    from simulate import seed_misconfigs

    repo.create_tables()
    snapshot.SNAPSHOT_DIR = rd.RUN_DIR / "snapshots"
    builder.REPORT_DIR = rd.RUN_DIR / "reports"
    if not seed:
        return
    truth = rd.RUN_DIR / "ground_truth.json"
    print("Seeding demo resources in moto...")
    seed_misconfigs.seed(truth)
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket=rd.PROD_BUCKET)
    # Drift happens before the first scan so the score only rises as fixes are applied.
    rd.simulate_drift("mscan-demo-drift-target", create=True)
    print("Running the first scan...")
    scan = run_scan()
    print(f"  {scan.total} results: {scan.failed} FAIL, {scan.passed} PASS, "
          f"{scan.errors} ERROR")
    evaluate.evaluate(scan.scan_id, truth, rd.RUN_DIR / "results")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--api-port", type=int, default=5000)
    ap.add_argument("--moto-port", type=int, default=5002)
    ap.add_argument("--no-seed", action="store_true", help="Start empty.")
    args = ap.parse_args(argv)

    for name, port in (("API", args.api_port), ("moto", args.moto_port)):
        if port_in_use(port):
            print(
                f"ERROR: port {port} ({name}) is already in use. Close the program "
                f"using it (a previous demo?) or pass --{name.lower()}-port."
            )
            return 1

    # Own folder and moto port, so the scripted demo (run_demo.py, demo/.run, port
    # 5001) can run at the same time without wiping this one.
    rd.RUN_DIR = rd.ROOT / "demo" / ".run-live"
    if rd.RUN_DIR.exists():
        shutil.rmtree(rd.RUN_DIR)
    rd.RUN_DIR.mkdir(parents=True)
    rd.configure_environment(args.moto_port)
    print(f"Starting moto on 127.0.0.1:{args.moto_port} ...")
    moto = rd.start_moto(args.moto_port)
    try:
        prepare(seed=not args.no_seed)
        from backend.app import app

        print(
            f"\nLive demo ready (moto, no AWS). API: http://127.0.0.1:{args.api_port}\n"
            "Start the dashboard in another terminal:  cd frontend; npm run dev\n"
            "Open http://localhost:5173   (Ctrl+C here to stop)\n"
        )
        app.run(host="127.0.0.1", port=args.api_port, debug=False, use_reloader=False)
    finally:
        moto.terminate()
        moto.wait(timeout=10)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

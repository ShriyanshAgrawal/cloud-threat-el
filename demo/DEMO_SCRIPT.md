# Demo script (about 7 minutes, fully offline)

Setup, once: `pip install -e .` then `npm install` in `frontend/`.

Run the scripted version in a terminal (pauses before each step with `--step`):

    python demo/run_demo.py --step

It starts a local moto server on 127.0.0.1:5001 (change with `--port`), uses its own
database under `demo/.run/`, and never contacts AWS.

For the dashboard (live, on moto) run `.\scripts\start-backend.ps1` and `.\scripts\start-frontend.ps1`,\nthen open http://localhost:5173. Or replay the recorded responses without moto:

    $env:FIXTURE_DIR = "demo/fixtures"; python -m backend.app      # PowerShell
    cd frontend; npm run dev

Re-record fixtures any time with `python demo/run_demo.py --record-fixtures`.

## Talk track

| Min | Step | Say |
|---|---|---|
| 0:00 | 1 Seed | "Eight resources, all named `mscan-demo-`: broken buckets and security groups plus two compliant decoys. We also create `prod-data-bucket` to test our safety gate." |
| 1:00 | 2 Scan | "35 CIS-mapped checks across S3, IAM, EC2, VPC, RDS and CloudTrail. Every resource gets PASS, FAIL, ERROR or NA. The weighted posture score is the number to move." |
| 2:00 | 3 Plan | "A plan is a dry run. We see the before and after configuration, the blast radius, the risk tier and a Terraform snippet. Nothing has changed in AWS." |
| 3:00 | 4 Refusals | "Executing without approval is refused. A prod bucket, even with approval, is refused because its name lacks the allowed prefix." |
| 4:00 | 5-6 Fix | "A named person approves. Tier 2 changes need an explicit impact acknowledgement. We snapshot, apply, verify by rescanning only that resource, then rescan everything. Score goes up." |
| 5:00 | 7 Rollback | "Undo from the snapshot. The finding comes back, so the rollback is real." |
| 5:45 | 8 Audit | "Every state change is in a hash chain. I edit one row; verification names the broken entry. I restore it and the chain is intact again." |
| 6:15 | 9 Evaluation | "Precision and recall against the seeded ground truth, fix success and regression rates, and a report." |
| 7:00 | Close | "Limits: 12 checks have no CIS v5.0.0 counterpart, results come from moto and a self-written ground truth, and real-AWS numbers need the team's own account run." |

## If something fails

- moto does not start: `pip install "moto[server]"`, or pick another `--port`.
- No time to run anything: use the recorded fixtures above and `demo/fixtures/sample_report.html`.

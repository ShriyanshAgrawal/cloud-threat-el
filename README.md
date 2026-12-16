# mscan: AWS misconfiguration scanner with approval-gated auto-remediation

mscan scans an AWS account with 35 CIS-mapped checks (S3, IAM, EC2, VPC, RDS, CloudTrail),
computes a weighted posture score, and fixes selected findings only after a named person
approves. Every fix is snapshotted, verified by rescanning, reversible, and recorded in a
hash-chained audit log. A CloudTrail poller flags configuration drift.

## Install

Requires Python 3.11 (Node 20+ for the dashboard).

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1          # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pip install --no-deps -e .           # registers the `mscan` command
```

`python -m mscan ...` works without the last step.

## Configure

Settings come from environment variables or a `.env` file (copy `.env.example`).

| Variable | Default | Meaning |
|---|---|---|
| `AWS_PROFILE` | none | Profile for the read-only scanner identity |
| `REGIONS` | `all` | `all` or a comma list, e.g. `us-east-1,ap-south-1` |
| `REMEDIATOR_ROLE_ARN` | none | Role assumed for fixes. Required to remediate real AWS |
| `ALLOWED_RESOURCE_PREFIXES` | `mscan-demo-` | Only resources whose name starts with one of these are changed |
| `PROTECTED_RESOURCES` | empty | Comma list of ids or names that are never changed |
| `DB_URL` | `sqlite:///mscan.db` | SQLAlchemy URL. Only SQLite is tested |
| `DEMO_BACKEND` | `aws` | `moto` sends every call to a local emulator |
| `MOTO_ENDPOINT_URL` | `http://127.0.0.1:5001` | Must be a loopback address |
| `RESULTS_DIR` | `eval/results` | Where evaluation output is written and read |
| `FIXTURE_DIR` | none | Serve recorded API responses (dashboard demo) |

## AWS and IAM setup

Use a sandbox account. Two identities are used, and the scanner code never touches the
remediator session.

1. **Scanner** (read-only): attach `iam/scanner_policy.json` to a user or SSO role and put
   it in `AWS_PROFILE`.
2. **Remediator** (changes resources): create a role with `iam/remediator_policy.json` and
   `iam/permission_boundary.json` as its boundary. Edit `iam/remediator_trust_policy.json`
   (replace `<ACCOUNT_ID>` and the principal) and use it as the trust policy. It requires
   MFA. Put the role ARN in `REMEDIATOR_ROLE_ARN`.
3. Resources the remediator may change are scoped by name: buckets, trails and RDS
   instances called `mscan-demo-*`, and security groups tagged `Name=mscan-demo-*`. IAM
   password policy and EBS default encryption are account-wide and cannot be scoped.

The policies were checked by recording every API call the code makes under moto and
comparing it with the policy files (`tests/test_iam_policy_coverage.py`). moto does not
enforce IAM, so they have not been run against live IAM. Check them first with
`aws iam simulate-principal-policy`.

## Use

```powershell
mscan scan [-s s3 -s ec2] [-r us-east-1] [--json out.json]
mscan plan <finding-id>                     # dry run: diff, blast radius, Terraform
mscan approve <plan-id> --approver alice [--ack-impact]   # tier 2 needs --ack-impact
mscan execute <plan-id>                     # snapshot, apply
mscan verify <plan-id>                      # rescan that resource only
mscan rollback <plan-id>
mscan report [<scan-id>] [--fmt html|pdf]
mscan audit-verify                          # reports the first broken audit entry
mscan drift --once                          # poll CloudTrail write events once
mscan drift --watch --interval 60           # poll until interrupted
mscan seed [--execute]                      # demo misconfigurations (dry run by default)
mscan cleanup                               # remove mscan-demo-* resources
mscan demo [--step]                         # offline demo on moto
```

`--i-know-what-im-doing` on `execute` overrides the name-prefix rule only. Approval,
protected resources, the `mscan:ignore=true` tag and tier-3 refusal still apply.

## Quick start on Windows (VS Code, PowerShell)

Open the repo folder in VS Code and use two terminals. No AWS account is needed: the
default demo runs against a local moto emulator.

```powershell
# One-time setup (Python 3.11, Node 20+)
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt -r requirements-dev.txt
pip install --no-deps -e .

# Terminal 1: moto emulator + seeded demo resources + first scan + API on port 5000
.\scripts\start-backend.ps1

# Terminal 2: dashboard (installs packages on first run)
.\scripts\start-frontend.ps1
```

Open **http://localhost:5173**. A banner at the top says which data source you are
looking at. Every start resets the demo to a clean state (about 30 seconds). If port
5000 or 5001 is busy, the backend script says so and exits; close the old process.

Demo path in the dashboard:

1. **Posture & Remediation**, overview: score and compliance charts.
2. **findings** tab: pick a high-severity failing finding (for example the S3 public access block on\n   `mscan-demo-public-bucket-1`), click **Plan fix**.
3. The **remediation** tab opens the plan: dry-run before/after, blast radius, Terraform.
   Click **Approve**, then **Execute**, then **Verify**.
4. Click **Run scan** again: the score and the finding update. **Rollback** undoes the fix.
5. **Audit**: every step, then **Verify chain**.
6. **Drift**: one change made outside the tool, detected with who and when.
   (moto has no CloudTrail, so this event is simulated; the rescan is real.)
7. **Reports**: HTML and PDF per scan. **Evaluation**: precision, recall, remediation rates.

Fixture mode (read-only, no backend processes besides Flask) replays recorded responses:

```powershell
$env:FIXTURE_DIR = "demo/fixtures"; python -m backend.app    # then .\scripts\start-frontend.ps1
```

The two modes are independent: the banner reads "live API on a local moto emulator" or
"recorded demo fixtures (read-only)". Scans and fixes are refused in fixture mode.

The API has no authentication and binds to 127.0.0.1 only. Keep it local.

## Dashboard and API
| Route | Purpose |
|---|---|
| `GET/POST /api/scans`, `GET /api/scans/<id>`, `GET /api/scans/<id>/findings` | Scans and findings |
| `GET /api/score/history`, `GET /api/score/<id>/explain`, `GET /api/compliance/<id>` | Score and CIS view |
| `POST /api/remediation/plan` (`{"finding_ids": [...]}`), `GET /api/remediation/plans` | Plans |
| `POST /api/remediation/<id>/approve\|reject\|execute\|rollback` | Plan actions |
| `GET /api/audit`, `GET /api/audit/verify` | Audit log and chain check |
| `GET /api/drift/events` | Drift found by the poller |
| `GET /api/reports/<scan-id>.html\|.pdf` | Reports |
| `GET /api/evaluation/latest` | Evaluation results |

The API has no authentication. See `docs/SECURITY.md`.

## Offline demo

`mscan demo` (or `python demo/run_demo.py`) starts a local moto server, seeds resources,
scans, plans, shows the refusals, fixes, verifies, rolls back, tampers with the audit log,
evaluates and writes a report. It never contacts AWS. Talk track: `demo/DEMO_SCRIPT.md`.

## Tests

```powershell
ruff check .
pytest
```

## Evaluation

`docs/EVALUATION.md` is generated by `python -m eval.render_doc` from result files.

## Limitations

- Evaluation numbers in the repo come from moto. Timings are not representative of AWS.
- The ground truth is written by the same people who wrote the checks, so it shows the
  checks match the authors' intent, not that they are right on real accounts.
- Tested against one account and one region at a time. No multi-account support.
- Checks are mapped to CIS AWS Foundations Benchmark v5.0.0. 12 of 35 checks have no CIS counterpart in v5.0.0 and are marked `N/A` with the reason in `cis_map.json`. CIS has since published newer versions; remap if your course requires one.
- Drift detection polls CloudTrail, so it is delayed by CloudTrail delivery time. It covers
  a fixed list of S3, security group, CloudTrail, IAM and RDS change events. The live demo\n  simulates the CloudTrail event, because moto does not implement LookupEvents.
- The security group fixer only revokes open SSH/RDP rules. Terraform snippets are
  suggestions and are not applied.
- Prowler comparison has not been run against a real Prowler file.
- Only SQLite is tested for the mscan tables.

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
| `MFA_SERIAL_NUMBER` | none | MFA device ARN of the `AWS_PROFILE` user. Required to remediate real AWS |
| `REMEDIATOR_SESSION_SECONDS` | `3600` | Lifetime of the MFA-backed remediator credentials |
| `ALLOWED_RESOURCE_PREFIXES` | `mscan-demo-` | Only resources whose name starts with one of these are changed |
| `PROTECTED_RESOURCES` | empty | Comma list of ids or names that are never changed |
| `DB_URL` | `sqlite:///mscan.db` | SQLAlchemy URL. Only SQLite is tested |
| `DEMO_BACKEND` | `aws` | `moto` sends every call to a local emulator |
| `MOTO_ENDPOINT_URL` | `http://127.0.0.1:5001` | Must be a loopback address |
| `RESULTS_DIR` | `eval/results` | Where evaluation output is written and read |
| `FIXTURE_DIR` | none | Serve recorded API responses (dashboard demo) |

## AWS and IAM setup

Use a sandbox account, never production. Two identities are used:

- **Scanner** (`AWS_PROFILE`): an IAM user with the read-only `iam/scanner_policy.json`.
  Scanning, viewing results and verifying fixes only ever use this identity.
- **Remediator**: a role that makes the changes. It can only be assumed by the scanner
  user *with MFA*, for a limited time, and the app never falls back to the scanner
  identity if that fails.

Run the setup as an administrator (`mscan-admin` below), replacing `<ACCOUNT_ID>`:

```powershell
# 1. Scanner user, read-only, with an access key for AWS_PROFILE
aws iam create-user --user-name mscan-scanner --profile mscan-admin
aws iam put-user-policy --user-name mscan-scanner --policy-name mscan-read --policy-document file://iam/scanner_policy.json --profile mscan-admin
aws iam create-access-key --user-name mscan-scanner --profile mscan-admin
aws configure --profile mscan-scanner        # paste the key; region e.g. ap-south-1
```

2. **Enable MFA on the scanner user.** In the AWS console: IAM > Users > `mscan-scanner` >
   Security credentials > *Assign MFA device* > Authenticator app, then scan the QR code
   with an authenticator app (Google Authenticator, Microsoft Authenticator, etc.).
3. **Find the MFA serial number.** It is the device ARN shown under *Multi-factor
   authentication* on that page, for example `arn:aws:iam::<ACCOUNT_ID>:mfa/scanner-phone`.
   Or run:

   ```powershell
   aws iam list-mfa-devices --user-name mscan-scanner --profile mscan-admin   # SerialNumber
   ```

```powershell
# 4. Remediator role. The iam/ files are filled in for account 283912199541 and user
#    mscan-scanner; change them if you use another account. Keep the MFA condition.
aws iam create-policy --policy-name mscan-boundary --policy-document file://iam/permission_boundary.json --profile mscan-admin
aws iam create-role --role-name mscan-remediator --assume-role-policy-document file://iam/remediator_trust_policy.json --permissions-boundary arn:aws:iam::<ACCOUNT_ID>:policy/mscan-boundary --profile mscan-admin
aws iam put-role-policy --role-name mscan-remediator --policy-name mscan-fix --policy-document file://iam/remediator_policy.json --profile mscan-admin

# 5. Let the scanner user assume that role (only with MFA).
aws iam put-user-policy --user-name mscan-scanner --policy-name mscan-assume --policy-document file://iam/scanner_assume_remediator_policy.json --profile mscan-admin
```

6. Copy `.env.example` to `.env` and set:

   ```
   DEMO_BACKEND=aws
   AWS_PROFILE=mscan-scanner
   REGIONS=ap-south-1
   REMEDIATOR_ROLE_ARN=arn:aws:iam::<ACCOUNT_ID>:role/mscan-remediator
   MFA_SERIAL_NUMBER=arn:aws:iam::<ACCOUNT_ID>:mfa/scanner-phone
   REMEDIATOR_SESSION_SECONDS=3600
   ```

   `REMEDIATOR_SESSION_SECONDS` must not exceed the role's maximum session duration
   (1 hour by default).

**Real-AWS remediation scope.** The remediator policy and permission boundary allow only:

- the nine S3 actions the four S3 fixers use, on `arn:aws:s3:::mscan-demo-*` buckets;
- `ec2:DescribeSecurityGroups` (read-only; AWS cannot scope it to resources), and
  revoking/re-adding ingress rules only on security groups tagged `Name=mscan-demo-*`;
- reading and switching EBS default encryption (an account-wide setting).

The boundary explicitly denies every other action, S3 actions on other buckets, and
security-group changes without the demo tag. `AWS_ENABLED_FIXERS` must list the same six
fixers; the other five (CloudTrail, RDS, IAM password policy, IMDSv2, ...) are refused on
AWS before any call and still work in moto. The executor's own checks stay on top: a
security group is only changed if its name starts with `mscan-demo-`, and EBS default
encryption is account-wide and tier 2, so approve it with the impact acknowledgement and
execute it from the CLI with `mscan execute <plan-id> --i-know-what-im-doing`.

The policies were checked by recording every API call the code makes under moto and
comparing it with the policy files (`tests/test_iam_policy_coverage.py`). moto does not
enforce IAM, so they have not been run against live IAM. Check them first with
`aws iam simulate-principal-policy`.

### Running against AWS, and the MFA code

```powershell
$env:AWS_PROFILE="mscan-admin"; $env:AWS_REGION="ap-south-1"
python -m simulate.seed_misconfigs            # dry run
python -m simulate.seed_misconfigs --execute  # creates mscan-demo-* resources
Remove-Item Env:AWS_PROFILE                   # the app uses AWS_PROFILE from .env

python -m backend.app                         # terminal 1: API on 127.0.0.1:5000
.\scripts\start-frontend.ps1                  # terminal 2: http://localhost:5173
```

- **Starting the backend:** it offers to take the MFA code straight away (input hidden,
  press Enter to skip). Scanning works without it.
- **In the dashboard:** the Remediation tab shows a *Remediator session* box. Type the
  current 6-digit code from your authenticator app and click *Start session*. Planning,
  executing and rolling back a fix need an active session. If one is missing, the API
  answers `401 mfa_required` and the box asks for a code.
- **On the CLI:** `mscan plan`, `mscan execute` and `mscan rollback` prompt for the code
  (hidden input) when no session is active. Each CLI command is its own process, so each
  one asks.
- **What is checked:** the app calls STS `AssumeRole` with `SerialNumber` and `TokenCode`.
  The code is used for that one call. Neither the code nor the temporary credentials are
  logged or written to disk; the audit trail records only the outcome
  (`RemediatorSession.ASSUMED` with the expiry time, or `ASSUME_FAILED` with the error
  code).
- **When credentials expire:** they are kept in memory for `REMEDIATOR_SESSION_SECONDS`.
  Five minutes before expiry they stop being used, so a fix never starts on credentials
  that may lapse mid-change. The next action asks for a new code. Restarting the backend
  also clears them. If AWS reports expired credentials during a fix, the session is
  dropped and the plan is marked FAILED; enter a new code and roll it back from the
  snapshot.
- **Errors:** a wrong or reused code, a serial that does not match the user's device, or a
  missing trust relationship each produce a specific message, and nothing is changed.

Clean up afterwards:

```powershell
$env:AWS_PROFILE="mscan-admin"; $env:AWS_REGION="ap-south-1"
python -m simulate.seed_misconfigs --cleanup
```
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
5000 or 5002 is busy, the backend script says so and exits; close the old process.
The scripted demo (`python demo/run_demo.py`, moto on 5001) uses a separate folder and port,
so it can run while the dashboard backend is up.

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
| `POST /api/remediation/<id>/approve\|reject\|execute\|verify\|rollback` | Plan actions (`401 mfa_required` on AWS without a remediator session) |
| `GET/POST/DELETE /api/remediator/session` | Remediator session status, start with `{"token_code": "123456"}`, end |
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

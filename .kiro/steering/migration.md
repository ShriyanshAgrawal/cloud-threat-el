---
inclusion: always
---
# Migration context (read first, applies to every task)

This repository is an EXISTING working project: a Threat Intelligence platform (Flask + Boto3 +
MySQL backend, React + TypeScript dashboard) that already contains a small AWS scanner
(S3, IAM, EC2 security groups, CloudTrail status), a findings schema, a risk-score explainer,
an incident history/state workflow, a dry-run-by-default attack simulator, and a dashboard shell.

We are CONVERTING it, in place, into a different project for a Cloud Security course:
"AWS Misconfiguration Scanner with Auto-Remediation": CIS-mapped checks across S3, IAM, EC2,
VPC, RDS and CloudTrail; a weighted posture score; approval-gated remediation with snapshot,
verify and rollback; a tamper-evident audit log; reports; a dashboard; and a demo.

## Prime directive: edit, do not rebuild

- Reuse before writing. Before creating any new file, search the repo for an existing module
  that does the same job and extend or refactor it.
- Strangler pattern: introduce new structures alongside old ones, migrate callers, then delete
  the old code in a dedicated final milestone. The app must run after every task.
- Keep existing API routes and frontend pages working until their replacement exists.
- Prefer small diffs. Do not reformat unrelated files. Do not rename files or move directories
  unless a task explicitly says so; use `git mv` when it does.
- Before refactoring a module, add characterization tests that capture its current behaviour
  (use moto), then refactor, then confirm the tests still pass.
- Never delete threat-intel code until Milestone 7. Until then it stays untouched.
- Never read, print, edit or commit `.env`. Use `.env.example`.
- Ask before: adding a dependency, changing the DB engine, deleting more than 3 files at once,
  or any command that talks to a real AWS account.

## What already exists and can be directly reused

| Existing module | Reuse role |
|---|---|
| `backend/aws_scanner/s3_scanner.py` | Adapt into `mscan/checks/s3.py` — wrap in registry, fix defects (a)(b)(f) |
| `backend/aws_scanner/iam_scanner.py` | Adapt into `mscan/checks/iam.py` — wrap in registry, fix defects (b)(c)(f) |
| `backend/aws_scanner/ec2_scanner.py` | Adapt into `mscan/checks/ec2.py` + `vpc.py` — fix (b)(d)(e), add VPC flow logs |
| `backend/detection/aws_detection.py` | Mine `DETECTION_RULES` for event→severity mappings used in drift trigger |
| `backend/log_analysis/cloudtrail_analyzer.py` | Repurpose as the drift poller — reuse SUSPICIOUS_EVENTS, caching, rate-limit protection |
| `backend/database/db.py` incident/state workflow | Model for remediation plan state machine — keep MySQL, add new tables |
| `simulate/simulate_attack.py` / `simulate_killchain.py` | Dry-run+execute+cleanup pattern → reuse as `simulate/seed_misconfigs.py` |
| `backend/utils/risk_scoring.py` | Replace internals with posture formula; keep `explain_risk_score()` signature |
| `backend/mscan/db/models.py` | Already has correct ORM tables: check_results, remediation_plans, approvals, audit_logs, score_history |
| `backend/mscan/cli.py` | Stub commands already exist; fill them in |
| `backend/mscan/core/config.py` | Settings already implemented with correct fields |
| `backend/mscan/core/session.py` | Scanner/remediator sessions already implemented with moto support |
| `frontend/src/pages/AWSFindings.tsx` | Rename role to Findings; adapt to new CheckResult schema |
| `frontend/src/pages/IncidentResponse.tsx` | Repurpose as Remediation; reuse approval/notes/state UI |
| `frontend/src/pages/IncidentMonitoring.tsx` | Repurpose as Drift; reuse live-event list |
| `frontend/src/components/StatCard.tsx` | Keep as-is |
| `frontend/src/components/SeverityChart.tsx` | Keep as-is; extend for posture charts |

## Target conventions

- Python 3.11, pydantic v2, pytest + moto, ruff. Type hints on all new and touched code.
- All AWS access goes through ONE session helper (`mscan/core/session.py`). Two identities:
  read-only scanner (`get_scanner_session()`) and a separate remediator (`get_remediator_session()`).
  Scanner code must NEVER import the remediator session.
- Every check returns PASS, FAIL, ERROR or NA for every relevant resource. No `except: pass`.
- Do not invent CIS control IDs. Use "TBD" in `cis_map.json`; the team fills them from the PDF.
- Windows PowerShell and Linux must both work.
- The Flask backend continues to run on port 5000. New mscan API routes are added under `/api/`
  prefix alongside existing routes, not replacing them until M7.

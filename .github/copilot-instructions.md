# Project context
We are building "mscan", an AWS misconfiguration scanner with CIS mapping, a weighted
posture score, approval-gated auto-remediation, post-fix verification, a tamper-evident
audit log, a web dashboard, and PDF/HTML reports. It is a college project (cloud security)
that must run safely against a personal AWS test account AND fully offline using moto.

# Stack
- Python 3.11, boto3, pydantic v2, SQLAlchemy 2 + SQLite, Flask 3 (+ flask-cors), Typer CLI,
  pytest + moto + pytest-cov, ruff, Jinja2, reportlab OR xhtml2pdf for PDF (NOT weasyprint:
  it is painful on Windows), networkx + scikit-learn only in the optional AI phase.
- Frontend: React + TypeScript + Vite + Recharts + Axios.
- Everything must run on Windows PowerShell and Linux.

# Repository layout (create exactly this)
mscan/
  backend/mscan/
    core/        models.py registry.py session.py config.py errors.py
    checks/      s3.py iam.py ec2.py vpc.py rds.py cloudtrail.py cis_map.json
    scoring/     posture.py
    remediation/ planner.py executor.py verifier.py rollback.py snapshot.py approvals.py
                 terraform_patch.py fixers/ (one file per service)
    audit/       hashchain.py
    drift/       poller.py trigger.py
    reports/     builder.py templates/report.html.j2
    api/         app.py routes/
    db/          models.py repo.py
    cli.py
  frontend/      (React app)
  simulate/      seed_misconfigs.py cleanup.py ground_truth.json
  eval/          evaluate.py compare_prowler.py benchmark.py results/
  demo/          run_demo.py fixtures/ DEMO_SCRIPT.md
  iam/           scanner_policy.json remediator_policy.json permission_boundary.json
  tests/
  docs/          ARCHITECTURE.md SECURITY.md EVALUATION.md
  .github/workflows/ci.yml
  .env.example   (never commit .env)

# Non-negotiable rules
1. SAFETY FIRST. No code path may modify AWS unless ALL are true: (a) a remediation plan
   exists, (b) it was shown as a dry-run diff, (c) a human approval record exists in the DB,
   (d) the resource name matches ALLOWED_RESOURCE_PREFIXES or the user passed --i-know-what-im-doing,
   (e) the resource is not tagged mscan:ignore=true and is not in the PROTECTED list.
2. Dry-run is the default everywhere. Executing needs an explicit flag AND an approved plan.
3. Two AWS identities: a READ-ONLY scanner session and a separate REMEDIATOR session
   (assume-role). Scanner code must never import the remediator session.
4. Never invent CIS control IDs. In cis_map.json use "TBD" for anything you are unsure of;
   a script validates the file and warns on TBD. The team fills IDs from the official PDF.
5. No silent failures. Never `except ClientError: pass`. Convert errors into a CheckResult
   with status ERROR and the error code. Every check returns PASS, FAIL, ERROR or NA
   (never only failures), so compliance % can be computed.
6. Every API call is paginated where applicable, uses botocore retry config
   (mode "standard", max_attempts 5), and respects a REGIONS setting (default: all enabled
   regions for regional services; global services such as IAM are queried once).
7. Every fixer implements: plan(), snapshot(), apply(), verify(), rollback(), to_terraform().
   Fixers are idempotent and must snapshot the previous configuration before changing it.
8. Never log or store secrets, access keys, or passwords. Redact ARNs of keys in logs.
9. Type hints everywhere, pydantic models at all boundaries, docstrings on public functions,
   ruff-clean. Small pure functions. No global state except config.
10. Every check and fixer ships with tests (moto where supported, botocore Stubber otherwise).
    Target >= 80% coverage on checks/ and remediation/.
11. Ask me before adding any dependency not listed above.
12. When something is ambiguous, state your assumption in a code comment and a TODO(team)
   marker instead of guessing silently.

# Data contracts
CheckResult: check_id, service, region, resource_id, resource_arn, status (PASS|FAIL|ERROR|NA),
  severity (CRITICAL|HIGH|MEDIUM|LOW|INFO), cis_control, cis_section, title, evidence (dict),
  explanation, remediation_text, auto_fixable (bool), fixer_id (optional),
  exposure (internet_reachable: bool), tags (dict), scan_id, timestamp.
Finding = a CheckResult with status FAIL.
RemediationPlan: id, finding_id, fixer_id, risk_tier (1|2|3), state, diff (before/after JSON),
  blast_radius (text list), created_by, created_at, approved_by, approved_at, executed_at,
  verified_at, snapshot_ref, terraform_patch.
Plan states: PLANNED -> PENDING_APPROVAL -> APPROVED | REJECTED -> EXECUTING -> EXECUTED
  -> VERIFIED | FAILED_VERIFY -> ROLLED_BACK.
Risk tiers: 1 = safe, reversible config change (needs approval); 2 = may disrupt workloads
  (approval + explicit impact acknowledgement); 3 = advisory only, tool never executes it.
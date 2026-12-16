# MIGRATION MAP — Threat Intel → AWS Misconfiguration Scanner

> **Status column key:** ✅ Done | 🔄 In Progress | ⏳ Planned | ❌ Remove (M7)

---

## Backend modules

| Path | What it does today | Decision | Target role in new project | Risk / coupling |
|---|---|---|---|---|
| `backend/app.py` | Flask root, all 23 routes | REFACTOR | Add `/api/*` mscan routes; keep TI routes until M7 | Imports everything — touch last |
| `backend/aws_scanner/s3_scanner.py` | S3 public-access, ACL, versioning (failures only, 2 swallowed errors, no encryption/TLS/logging) | REFACTOR | Source material for `mscan/checks/s3.py` | Defects a,b,f |
| `backend/aws_scanner/iam_scanner.py` | IAM password policy, MFA, key age, AdminAccess (failures only, 3 swallowed errors, MFA false-positive) | REFACTOR | Source material for `mscan/checks/iam.py` | Defects b,c,f |
| `backend/aws_scanner/ec2_scanner.py` | EC2 SGs + CloudTrail status (failures only, 1 swallowed error, uniform severity, single-region) | REFACTOR | Source material for `mscan/checks/ec2.py` + `vpc.py` | Defects b,d,e,f |
| `backend/aws_scanner/scanner.py` | Calls all three legacy scanners, returns merged list | REPURPOSE | Thin adapter that wraps legacy scanners behind registry for `/scan` backward-compat | Callers: `app.py` |
| `backend/aws_scanner/__init__.py` | Empty | KEEP | — | — |
| `backend/detection/aws_detection.py` | 28 DETECTION_RULES + honeytoken check; calls `explain_risk_score` | REPURPOSE | Mine DETECTION_RULES for drift trigger event list; keep honeytoken logic | Used by `app.py` `/incidents/sync` |
| `backend/detection/response_recommendations.py` | Static response steps per event | KEEP→REMOVE-LATER | Useful reference for fixer blast-radius notes; remove in M7 | — |
| `backend/correlation/threat_correlator.py` | IP-vs-IOC matching | REMOVE-LATER | No role in posture scanner | Callers: `app.py` /correlate, /incidents/sync |
| `backend/threat_intelligence/ioc_collector.py` | OTX pulse fetcher | REMOVE-LATER | No role | Callers: `app.py` /collect-iocs |
| `backend/threat_intelligence/ioc_enrichment.py` | AbuseIPDB lookup | REMOVE-LATER | No role | — |
| `backend/mitre/attack_mapper.py` | Event→ATT&CK mapper | REMOVE-LATER | MITRE framing not needed in posture scanner | Callers: `app.py` /mitre, /incidents/sync |
| `backend/mitre/coverage.py` | MITRE coverage heatmap | REMOVE-LATER | No role | Callers: `app.py` /coverage |
| `backend/honeytoken/honeytoken.py` | Honeytoken CRUD + is_honeytoken() | REMOVE-LATER | No role in posture scanner | Callers: `app.py`, `aws_detection.py` |
| `backend/attribution/attributor.py` | Jaccard group attribution | REMOVE-LATER | No role | Callers: `campaigns.py` |
| `backend/attribution/campaigns.py` | 6-hour campaign clustering | REMOVE-LATER | No role | Callers: `app.py` /campaigns |
| `backend/attribution/groups.json` | 8 threat-group TTP lists | REMOVE-LATER | No role | — |
| `backend/intel_quality/quality.py` | IOC quality scoring | REMOVE-LATER | No role | Callers: `app.py` /intel-quality |
| `backend/log_analysis/cloudtrail_analyzer.py` | CloudTrail LookupEvents fetcher, 60s cache, rate-limit protection | REPURPOSE | Drift poller — reuse SUSPICIOUS_EVENTS set, caching/lock design | Used by `app.py` 5 routes |
| `backend/database/db.py` | All MySQL helpers (IOC, incidents, source_reputation, honeytoken) | REFACTOR | Keep for existing TI routes; add `save_check_results`, `save_scan` etc. in M1; remove TI-specific functions in M7 | Central dependency |
| `backend/utils/risk_scoring.py` | Incident/IOC risk score (40%+30%+30%) | REFACTOR | Replace internals with posture formula; keep `calculate_risk_score` / `explain_risk_score` signatures so callers survive | Callers: `aws_detection.py`, `db.py` |
| `backend/incident_response/response.py` | Empty | REMOVE-LATER | Nothing to keep | — |
| **`backend/mscan/`** (entire subtree) | Partially-built posture scanner with correct ORM models, Typer CLI, settings, session helper | **PRIMARY BUILD TARGET** | Fill all empty stubs per milestones | 24 empty files |
| `backend/mscan/core/config.py` | Pydantic settings — implemented ✅ | KEEP | Used by session, CLI | — |
| `backend/mscan/core/session.py` | Scanner + remediator sessions — implemented ✅ | KEEP | Used by all checks and executor | — |
| `backend/mscan/db/models.py` | 6 ORM models — implemented ✅ | KEEP | scans, check_results, remediation_plans, approvals, audit_logs, score_history | — |
| `backend/mscan/db/repo.py` | `create_tables`, `get_session_factory` — minimal | REFACTOR | Add all query functions (save_scan, get_findings, etc.) | — |
| `backend/mscan/cli.py` | Typer CLI — 11 stub commands | REFACTOR | Fill each command per milestone | — |
| `backend/mscan/checks/*.py` | All 6 service check files — empty | ADD (fill) | 35 checks total | — |
| `backend/mscan/checks/cis_map.json` | Empty `{}` | ADD (fill) | CIS mappings for all 35 checks | — |
| `backend/mscan/scoring/posture.py` | Empty | ADD (fill) | Posture score formula | — |
| `backend/mscan/remediation/*.py` | All empty | ADD (fill) | Full remediation pipeline | — |
| `backend/mscan/audit/hashchain.py` | Empty | ADD (fill) | Hash-chained audit log | — |
| `backend/mscan/drift/*.py` | Both empty | ADD (fill) | Config-change event polling | — |
| `backend/mscan/api/app.py` | Empty | ADD (fill) | Flask Blueprint for `/api/*` routes | — |
| `backend/mscan/reports/builder.py` | Empty | ADD (fill) | HTML+PDF report generator | — |

---

## Frontend pages

| Path | What it does today | Decision | Target role | Risk |
|---|---|---|---|---|
| `frontend/src/pages/Dashboard.tsx` | IOC/incident stats, 2 bar charts | REFACTOR | Posture score gauge, score-over-time, severity donut, compliance per CIS section | Re-layout, keep components |
| `frontend/src/pages/AWSFindings.tsx` | Scan findings table with severity filter + expand/collapse | REPURPOSE | **Findings** — same layout, adapt to CheckResult schema (add status column, CIS, fixer button) | Low — schema change only |
| `frontend/src/pages/IncidentResponse.tsx` | Incident workflow (Open/Investigating/Resolved), recommendations, history | REPURPOSE | **Remediation** — reuse state workflow, replace incident fields with plan fields, add diff viewer, tier badge | Medium — field rename |
| `frontend/src/pages/IncidentMonitoring.tsx` | Live CloudTrail event list + IOC correlation | REPURPOSE | **Drift** — keep event list, replace IOC correlation with drift-introduced findings | Low |
| `frontend/src/pages/MITREAnalysis.tsx` | MITRE technique table | REMOVE-LATER (M7) | No role | — |
| `frontend/src/pages/ThreatIntelligence.tsx` | OTX IOC collection + table | REMOVE-LATER (M7) | No role | — |
| `frontend/src/pages/Campaigns.tsx` | Campaign clustering + attribution | REMOVE-LATER (M7) | No role | — |
| `frontend/src/pages/Honeytokens.tsx` | Honeytoken CRUD | REMOVE-LATER (M7) | No role | — |
| `frontend/src/pages/IntelQuality.tsx` | IOC quality scoring | REMOVE-LATER (M7) | No role | — |
| `frontend/src/pages/Coverage.tsx` | MITRE coverage heatmap | REMOVE-LATER (M7) | No role | — |
| **ADD** `frontend/src/pages/AuditLog.tsx` | — | ADD | Audit log table + verify-chain button | — |
| **ADD** `frontend/src/pages/Reports.tsx` | — | ADD | Download HTML/PDF report per scan | — |
| **ADD** `frontend/src/pages/Evaluation.tsx` | — | ADD | Precision/recall/F1 tables, scan time, MTTR | — |
| `frontend/src/components/StatCard.tsx` | Metric card | KEEP | Same | — |
| `frontend/src/components/SeverityChart.tsx` | Bar chart | KEEP | Reuse for posture charts | — |
| `frontend/src/services/api.ts` | Axios client + all interfaces | REFACTOR | Add CheckResult, Plan, AuditEntry interfaces; add mscan API functions | Low — additive |
| `frontend/src/App.tsx` | 10-page router | REFACTOR | Swap page imports per milestone; add new pages | — |

---

## Scripts

| Path | Decision | Target role |
|---|---|---|
| `simulate/simulate_attack.py` | REPURPOSE | Pattern reference for `simulate/seed_misconfigs.py` |
| `simulate/simulate_killchain.py` | REPURPOSE | Pattern reference for `simulate/seed_misconfigs.py` |
| `simulate/seed_demo_ioc.py` | REMOVE-LATER | No role |
| `simulate/clear_platform_data.py` | REPURPOSE | Rename to `simulate/cleanup.py`; replace TI-table wipes with mscan-demo- prefix sweep |
| **ADD** `simulate/seed_misconfigs.py` | ADD | Seed deliberately-misconfigured mscan-demo- resources + ground_truth.json |
| **ADD** `simulate/cleanup.py` | ADD | Stateless sweep of mscan-demo- resources |
| **ADD** `eval/evaluate.py` | ADD | Precision/recall/F1 vs ground_truth.json |
| **ADD** `eval/benchmark.py` | ADD | Scan timing, remediation success rate |
| `migrate_incidents.py` | KEEP | Still needed for MySQL tables until M7 |
| `integration_check.py` | KEEP | Dev sanity check; extend to cover mscan modules |

---

## Database tables

| Table | DB | Decision | Notes |
|---|---|---|---|
| `iocs` | MySQL | REMOVE-LATER (M7) | No role in posture scanner |
| `incidents` | MySQL | REPURPOSE → `remediation_plans` | The state-machine columns (status, investigation_notes, created_at) map directly; rename in M4 |
| `incident_history` | MySQL | REPURPOSE → `plan_history` | Same shape; rename in M4 |
| `honeytokens` | MySQL | REMOVE-LATER (M7) | No role |
| `source_reputation` | MySQL | REMOVE-LATER (M7) | No role |
| `scans` | SQLite (mscan) | KEEP | Already correct |
| `check_results` | SQLite (mscan) | KEEP | Already correct |
| `remediation_plans` | SQLite (mscan) | KEEP | Already correct |
| `approvals` | SQLite (mscan) | KEEP | Already correct |
| `audit_logs` | SQLite (mscan) | KEEP | Already correct |
| `score_history` | SQLite (mscan) | KEEP | Already correct |

---

## Defect status

| Defect | Confirmed | Fixed in |
|---|---|---|
| (a) Scanners emit only failures, never passes | ✅ | M2 |
| (b) Errors swallowed with `except ClientError: pass` (6 locations) | ✅ | M2 |
| (c) IAM MFA check flags users with no console password | ✅ | M2 |
| (d) EC2 SG severity same regardless of port | ✅ | M2 |
| (e) EC2 + CloudTrail single-region only | ✅ | M2 |
| (f) No root checks, no S3 encryption/TLS/logging, no RDS/VPC checks | ✅ | M2 |
| (g) Risk score is IOC-oriented not posture | ✅ | M3 |
| (h) Tests empty (zero coverage on main app) | ✅ | M0 onwards |

---

## REMOVE-LATER dependency list (for M7)

Before deleting each TI feature, all these references must be removed first:

### IOC / Threat Intelligence
- `app.py` routes: `/collect-iocs`, `/iocs`, `/correlate`, `/intel-quality`, `/incidents/<id>/feedback`
- `app.py` imports: `ioc_collector`, `threat_correlator`, `intel_quality`
- `database/db.py` functions: `save_iocs`, `get_all_iocs`, `save_honeytoken_ioc`, `set_incident_feedback`, `get_source_reliability`, `get_all_source_reputations`, `sync_source_ioc_counts`
- MySQL tables: `iocs`, `source_reputation`
- Frontend: `ThreatIntelligence.tsx`, `IntelQuality.tsx`

### MITRE / Coverage
- `app.py` routes: `/mitre`, `/coverage`, `/timeline`
- `app.py` imports: `attack_mapper`, `coverage`
- Frontend: `MITREAnalysis.tsx`, `Coverage.tsx`

### Honeytokens
- `app.py` routes: `/honeytokens` (GET/POST/DELETE), `/incidents/<id>/feedback`
- `app.py` imports: `honeytoken`
- `detection/aws_detection.py`: import of `is_honeytoken`, `save_honeytoken_ioc`
- MySQL table: `honeytokens`
- Frontend: `Honeytokens.tsx`

### Attribution / Campaigns
- `app.py` routes: `/campaigns`, `/attribution/<id>`
- `app.py` imports: `campaigns`, `attributor`
- Frontend: `Campaigns.tsx`

### Incidents (legacy TI-flavoured)
- `app.py` routes: `/incidents`, `/incidents/sync`, `/incidents/<id>` PUT, `/incidents/<id>/history`, `/recommendations/<event>`
- `database/db.py` functions: `save_incidents`, `get_all_incidents`, `update_incident`, `get_incident_history`, `get_dashboard_stats`
- MySQL tables: `incidents`, `incident_history`
- Frontend: `IncidentResponse.tsx` (after Remediation page exists), `IncidentMonitoring.tsx` (after Drift page exists)

---

## Milestone order

| Milestone | Description | App state after |
|---|---|---|
| **M0** | Branch + tag, characterization tests for existing scanners and key routes (moto), CI with ruff + pytest | Green CI, all existing routes verified |
| **M1** | Core: CheckResult superset model, registry, orchestrator, persistence adapter, `/api/scans` endpoints | Old routes + new `/api/scans` both work |
| **M2** | 35 checks (migrate existing 3 scanners + add 32 more), fix all 8 defects, cis_map.json + validator | Full check coverage, all tests green |
| **M3** | Posture score, compliance %, score history, explain endpoint | Dashboard shows real posture score |
| **M4** | Full remediation pipeline (planner, snapshot, approvals, executor, verifier, rollback, audit chain, Terraform patches, tier-1/2/3 fixers, IAM policy files) | End-to-end `scan→plan→approve→execute→verify→rollback` works |
| **M5** | Drift poller/trigger, seeder (seed_misconfigs.py), cleanup, evaluation (evaluate.py, benchmark.py, Prowler parser) | Demo loop works; evaluation numbers generated |
| **M6** | Frontend: adapt Dashboard, AWSFindings→Findings, IncidentResponse→Remediation, IncidentMonitoring→Drift; add AuditLog, Reports, Evaluation pages | All new pages functional |
| **M7** | Remove TI code per dependency list above; fix all dangling imports; optional SQLite-only switch | Zero TI code, all tests + build green |
| **M8** | Reports (HTML+PDF), README, ARCHITECTURE.md, SECURITY.md, EVALUATION.md, offline moto demo, narrated demo script, fixtures, final QA | Complete project ready for submission |

---

## Open questions

1. **DB engine for `mscan`**: The posture scanner uses SQLite by default (`mscan/db/models.py`) while the TI platform uses MySQL (`backend/database/db.py`). Should they remain separate databases (simplest, lowest risk) or should mscan tables be migrated into MySQL in M7? Recommend: keep them separate until M7, then decide.
2. **`incidents` table reuse**: The existing MySQL `incidents` table has the right lifecycle columns for remediation plans. Should we reuse it (rename, add columns) or keep mscan's SQLite `remediation_plans`? Recommend: keep mscan's SQLite schema (already correct) and remove MySQL incidents in M7.
3. **Port conflict (resolved)**: Flask runs on port 5000. The moto endpoint was hard-coded to 5000 in `session.py`, which collided with Flask. It is now the `MOTO_ENDPOINT_URL` setting, defaulting to `http://127.0.0.1:5001`, and only loopback URLs are accepted.
4. **CIS benchmark version**: Which version of CIS AWS Foundations Benchmark should `cis_map.json` reference? The team must choose from the official PDF before submission. The current placeholder is "TBD".
5. **`simulate/seed_normal_activity.py`**: This script adds normal CloudTrail background events for the TI demo. Should it be removed in M7 or kept as-is? Recommend: remove in M7 with the rest of the TI simulator scripts.

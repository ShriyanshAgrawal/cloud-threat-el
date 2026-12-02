# AWS Cloud Threat Intelligence Platform — Complete AI Context Document

This document is a full technical reference for an AI assistant (or human developer) to understand every file, module, feature, data flow, and design decision in this project. Nothing is omitted.

---

## 1. Project Overview

**Name:** AWS Cloud Threat Intelligence and Security Monitoring Platform  
**Purpose:** A full-stack academic/demonstration project that integrates AWS security scanning, CloudTrail log analysis, external threat intelligence, IOC correlation, behavioral detection, MITRE ATT&CK mapping, honeytoken detection, adversary attribution, campaign grouping, intel quality scoring, detection coverage heat-mapping, and incident response into a single web dashboard.

**Stack:**
- Backend: Python 3.11, Flask 3, Boto3, SQLAlchemy 2, PyMySQL, python-dotenv, requests
- Frontend: React 19, TypeScript, Vite 8, Axios, Recharts
- Database: MySQL 8
- Cloud: AWS (CloudTrail, IAM, S3, EC2, Security Groups)
- Threat Intelligence: AlienVault OTX

---

## 2. Repository Structure

```
Cloud_Threat EL/
├── .env                          # Environment variables (never committed)
├── .gitignore
├── requirements.txt              # Python dependencies
├── migrate_incidents.py          # Idempotent DB migration script
├── README.md                     # User-facing project README
├── AI_CONTEXT_README.md          # This file
├── integration_check.py          # Backend integration test (no AWS calls)
├── check_attribution.py          # Attribution/campaign unit tests
├── check_honeytoken.py           # Honeytoken unit tests
├── check_intel_quality.py        # Intel quality unit tests
│
├── backend/                      # Flask API + all Python modules
│   ├── __init__.py
│   ├── app.py                    # Flask routes — the single entry point
│   ├── config.py                 # (empty placeholder)
│   │
│   ├── aws_scanner/              # AWS resource misconfiguration scanner
│   │   ├── __init__.py
│   │   ├── scanner.py            # Orchestrates s3 + iam + ec2 scans
│   │   ├── s3_scanner.py         # S3 public access, ACL, versioning
│   │   ├── iam_scanner.py        # IAM users, MFA, key age, admin policies
│   │   └── ec2_scanner.py        # Security groups, CloudTrail status
│   │
│   ├── log_analysis/
│   │   └── cloudtrail_analyzer.py  # CloudTrail fetch + classification + cache
│   │
│   ├── threat_intelligence/
│   │   ├── __init__.py
│   │   ├── ioc_collector.py      # AlienVault OTX pulse fetcher
│   │   └── ioc_enrichment.py     # AbuseIPDB reputation check (optional)
│   │
│   ├── correlation/
│   │   └── threat_correlator.py  # Match CloudTrail IPs against IOC IPv4/IPv6
│   │
│   ├── detection/
│   │   ├── __init__.py
│   │   ├── aws_detection.py      # Behavioral detection rules + honeytoken check
│   │   └── response_recommendations.py  # Per-event response steps
│   │
│   ├── mitre/
│   │   ├── __init__.py
│   │   ├── attack_mapper.py      # Event → MITRE technique mapping
│   │   └── coverage.py           # Tactic×technique coverage matrix
│   │
│   ├── attribution/
│   │   ├── __init__.py
│   │   ├── groups.json           # 8 threat groups with ATT&CK technique sets
│   │   ├── attributor.py         # Jaccard similarity attribution engine
│   │   └── campaigns.py          # 6-hour sliding window campaign grouping
│   │
│   ├── honeytoken/
│   │   ├── __init__.py
│   │   └── honeytoken.py         # Honeytoken CRUD + is_honeytoken() matcher
│   │
│   ├── intel_quality/
│   │   ├── __init__.py
│   │   └── quality.py            # IOC quality scoring (reliability+freshness+match)
│   │
│   ├── database/
│   │   ├── __init__.py
│   │   └── db.py                 # SQLAlchemy engine + all DB helpers
│   │
│   ├── utils/
│   │   ├── __init__.py
│   │   └── risk_scoring.py       # Rule-based 0-100 risk scoring
│   │
│   └── incident_response/
│       ├── __init__.py
│       └── response.py           # (empty placeholder)
│
├── frontend/
│   ├── index.html
│   ├── package.json
│   ├── tsconfig.json / tsconfig.app.json / tsconfig.node.json
│   ├── vite.config (inferred from package.json)
│   └── src/
│       ├── main.tsx              # React entry point
│       ├── App.tsx               # Router — all 10 page routes
│       ├── App.css               # Full design system (dark theme)
│       ├── index.css             # Reset only
│       ├── assets/               # Static images
│       ├── components/           # (placeholder files, logic is in pages)
│       ├── services/
│       │   └── api.ts            # Axios client + all TypeScript interfaces
│       └── pages/
│           ├── Dashboard.tsx
│           ├── ThreatIntelligence.tsx
│           ├── AWSFindings.tsx
│           ├── IncidentMonitoring.tsx
│           ├── MITREAnalysis.tsx
│           ├── IncidentResponse.tsx
│           ├── Campaigns.tsx
│           ├── Honeytokens.tsx
│           ├── IntelQuality.tsx
│           └── Coverage.tsx
│
├── simulate/
│   ├── simulate_attack.py        # 5-step attack chain simulation
│   └── seed_demo_ioc.py          # Inserts caller's public IP as demo IOC
│
├── config/                       # (empty)
└── data/
    ├── iocs/                     # (empty placeholder)
    └── logs/                     # (empty placeholder)
```

---

## 3. Environment Variables (.env)

```
DB_USER=root
DB_PASSWORD=root
DB_HOST=localhost
DB_NAME=threat_intelligence

AWS_REGION=ap-south-1

OTX_API_KEY=<AlienVault OTX key>
ABUSEIPDB_API_KEY=<AbuseIPDB key>
```

Never committed to git. Used by `python-dotenv`'s `load_dotenv()` at startup.

---

## 4. Database Schema

### Table: `iocs`
```sql
id              INT PK AUTO_INCREMENT
indicator       VARCHAR(255) NOT NULL
indicator_type  VARCHAR(50)             -- IPv4, IPv6, domain, URL, hostname, FileHash-SHA256, CVE, YARA, etc.
source          VARCHAR(100)            -- e.g. "OTX: pulse name" or "Honeytoken" or "Demo"
severity        VARCHAR(30)             -- CRITICAL, HIGH, MEDIUM, LOW, UNASSESSED
confidence      INT                     -- 0-100
first_seen      DATETIME
last_seen       DATETIME
created_at      TIMESTAMP DEFAULT NOW()
UNIQUE KEY (indicator, source)
```

### Table: `incidents`
```sql
id                   INT PK AUTO_INCREMENT
incident_key         VARCHAR(64) UNIQUE   -- SHA-256 dedup key
incident_name        VARCHAR(255)         -- legacy column (unused)
title                VARCHAR(500)
event_name           VARCHAR(200)         -- CloudTrail event e.g. "CreateAccessKey"
username             VARCHAR(200)
source_ip            VARCHAR(100)
severity             VARCHAR(30)          -- CRITICAL/HIGH/MEDIUM/LOW
description          TEXT                 -- detection reason
recommended_action   TEXT                 -- legacy
approval_status      VARCHAR(50)          -- legacy
remediation_status   VARCHAR(50)          -- legacy
matched_indicator    VARCHAR(500)         -- IOC that triggered the correlation
matched_source       VARCHAR(200)
mitre_technique_id   VARCHAR(50)          -- e.g. "T1098.001"
mitre_technique_name VARCHAR(200)
status               VARCHAR(50)          -- Open / Investigating / Resolved
investigation_notes  TEXT
risk_score           FLOAT               -- 0-100
feedback             VARCHAR(20)          -- NULL / TruePositive / FalsePositive
created_at           TIMESTAMP DEFAULT NOW()
```

### Table: `incident_history`
```sql
id                   INT PK AUTO_INCREMENT
incident_id          INT FK → incidents(id) ON DELETE CASCADE
previous_status      VARCHAR(30)
new_status           VARCHAR(30)
investigation_notes  TEXT
changed_at           TIMESTAMP DEFAULT NOW()
```

### Table: `honeytokens`
```sql
id          INT PK AUTO_INCREMENT
token_type  VARCHAR(50)  NOT NULL   -- access_key_id / iam_username / bucket_name
token_value VARCHAR(255) NOT NULL
label       VARCHAR(255)
created_at  TIMESTAMP DEFAULT NOW()
UNIQUE KEY (token_value)
```

### Table: `source_reputation`
```sql
source          VARCHAR(200) PK
reliability     FLOAT DEFAULT 0.5   -- 0.0-1.0, analyst-adjusted
hits            INT DEFAULT 0        -- TruePositive feedback count
false_positives INT DEFAULT 0        -- FalsePositive feedback count
total_iocs      INT DEFAULT 0        -- synced from iocs table
updated_at      TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
```

### Legacy tables (exist in DB, not actively used)
- `security_findings` — from an earlier version
- `suspicious_events` — from an earlier version

---

## 5. Backend Modules — Detailed

### 5.1 `backend/app.py` — Flask API

The single Flask application file. All routes are defined here. CORS is configured to allow `http://localhost:5173` and `http://127.0.0.1:5173`.

**Routes:**

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Health check |
| GET | `/dashboard` | Aggregate DB stats (no AWS calls) |
| GET | `/scan` | Run AWS security scanner |
| GET | `/analyze-logs?hours=24` | CloudTrail analysis (cached 60s) |
| POST | `/collect-iocs` | Fetch OTX indicators, save to DB |
| GET | `/iocs?type=IPv4` | Retrieve stored IOCs |
| GET | `/correlate` | Match CloudTrail IPs vs IOC table |
| GET | `/mitre` | MITRE ATT&CK technique mapping |
| GET | `/incidents?status=Open` | List incidents |
| POST | `/incidents/sync` | Run detection + save new incidents |
| PUT | `/incidents/<id>` | Update status and investigation notes |
| GET | `/incidents/<id>/history` | Status change audit log |
| PUT | `/incidents/<id>/feedback` | Record TP/FP, adjust source reliability |
| GET | `/timeline` | Chronological attack timeline |
| GET | `/recommendations/<event_name>` | Response steps for an event |
| GET | `/coverage?group=APT29` | Detection coverage heat-map matrix |
| GET | `/intel-quality` | Per-source IOC quality report |
| GET | `/honeytokens` | List registered honeytokens |
| POST | `/honeytokens` | Register a new honeytoken |
| DELETE | `/honeytokens/<id>` | Delete a honeytoken |
| GET | `/campaigns` | List attack campaigns from incidents |
| GET | `/attribution/<campaign_id>` | Full attribution for one campaign |

---

### 5.2 `backend/aws_scanner/`

**`scanner.py`** — Calls `scan_s3()`, `scan_iam()`, `scan_ec2()` and merges their results.

**`s3_scanner.py`** — Checks every S3 bucket for:
- `get_public_access_block` — flags incomplete or missing public access block (HIGH)
- `get_bucket_acl` — flags AllUsers/AuthenticatedUsers grants (HIGH)
- `get_bucket_versioning` — flags disabled versioning (LOW)
- Handles `NoSuchPublicAccessBlockConfiguration`, `AccessDenied`, generic `ClientError`

Each finding returns: `resource`, `type`, `issue`, `severity`, `explanation`, `remediation`, `scan_status`

**`iam_scanner.py`** — Checks:
- Account password policy (min length, uppercase, numbers)
- Per-user: MFA devices, access key age > 90 days, AdministratorAccess attached

**`ec2_scanner.py`** — Checks:
- Security group ingress rules for 0.0.0.0/0 and ::/0, with port-specific severity for SSH/RDP/MySQL/Redis/MongoDB etc.
- CloudTrail trail existence and logging status

---

### 5.3 `backend/log_analysis/cloudtrail_analyzer.py`

**Key design decisions:**

1. **Two-region fetch:** Queries `AWS_REGION` (from env) AND `us-east-1` because IAM global events are recorded in `us-east-1`. Results are merged and deduplicated on `(event_name, event_time, username)`.

2. **Thread-safe TTL cache (60 seconds):**
   - `_cache_lock` — guards the cache variables
   - `_fetch_lock` — ensures only one real AWS fetch runs at a time
   - Double-check pattern: check cache before acquiring fetch lock, then check again inside the lock (prevents thundering herd)
   - All routes (`/analyze-logs`, `/correlate`, `/mitre`, `/incidents/sync`, `/timeline`) share the same cached result within the TTL window

3. **Event classification:**
   - `SUSPICIOUS_EVENTS` set — any event in this set is flagged `is_suspicious=True`
   - `_is_read_only()` — Describe*/List*/Get* events are tagged `is_read_only=True` and NOT flagged suspicious
   - `failed_auth` — ConsoleLogin with `responseElements.ConsoleLogin == "Failure"`
   - `EVENT_CATEGORIES` dict — human-readable category for each suspicious event

4. **Throttle handling:** `ClientError` with `ThrottlingException` is caught per region; partial results are returned rather than empty list.

---

### 5.4 `backend/threat_intelligence/ioc_collector.py`

Fetches indicators from AlienVault OTX subscribed pulses.

- `OTX_BASE = "https://otx.alienvault.com/api/v1"`
- Pages through `/pulses/subscribed` up to `max_pages=5` (configurable)
- `_derive_severity(pulse)` — infers CRITICAL/HIGH/MEDIUM/LOW from pulse tags/name keywords
- Default confidence: 70 for all OTX subscribed-feed indicators
- Source stored as `"OTX: {pulse_name}"` truncated to 100 chars
- Returns list of dicts with: `indicator`, `type`, `source`, `severity`, `confidence`

---

### 5.5 `backend/correlation/threat_correlator.py`

- Builds a dict of `{normalized_ip: ioc_row}` from all stored IPv4/IPv6 IOCs
- `normalize_ip()` uses `ipaddress.ip_address()` for canonical form; handles `[...]` IPv6 brackets
- For each CloudTrail event, checks `source_ip` against the dict
- Returns alerts with: `event`, `username`, `source_ip`, `event_time`, `severity`, `matched_indicator`, `matched_source`, `confidence`

**Limitation:** Only matches IP-type indicators. Domain/URL/hash correlation not implemented.

---

### 5.6 `backend/detection/aws_detection.py`

**Two detection paths:**

1. **Honeytoken check (runs FIRST, before any error_code skip):**
   - Calls `is_honeytoken(event)` from `backend/honeytoken/honeytoken.py`
   - Checks three locations: `access_key_id` field, `username`, `request_parameters.bucketName`
   - If matched: severity=CRITICAL, risk_score=100, category="Honeytoken Triggered"
   - Automatically calls `save_honeytoken_ioc(source_ip)` to add the IP to IOC table
   - **Fires even on AccessDenied/failed calls** — intentional, any touch of a honeytoken is evidence

2. **Rule-based detection:**
   - `DETECTION_RULES` dict maps event names → {severity, category, reason}
   - `ConsoleLogin` with `failed_auth=True` → Authentication Failure (MEDIUM)
   - Completed `ConsoleLogin` without failure → skipped (normal)
   - Events with `error_code` set → skipped (action did not complete)
   - Each finding includes `risk_score` and `risk_factors` from `explain_risk_score()`

**Detection rules cover:** IAM credential modifications, privilege escalation, network security changes, logging tampering, S3 security changes, MFA deactivation.

---

### 5.7 `backend/detection/response_recommendations.py`

Dict mapping event names to structured response objects:
```python
{
    "steps": [...],           # ordered list of investigation/response steps
    "automated_safe": bool,   # whether a safe automated action exists
    "aws_command": str|None   # example AWS CLI command
}
```
Covers: CreateAccessKey, CreateLoginProfile, AttachUserPolicy, PutUserPolicy, AttachRolePolicy, CreatePolicyVersion, AddUserToGroup, AuthorizeSecurityGroupIngress, StopLogging, DeleteTrail, UpdateTrail, PutBucketPolicy, DeleteBucketPolicy, PutBucketAcl, ConsoleLogin, plus a default fallback.

---

### 5.8 `backend/mitre/attack_mapper.py`

`MITRE_MAPPING` dict keyed on CloudTrail event name, each entry has:
- `technique` — parent technique ID (e.g. "T1562")
- `sub` — sub-technique ID if applicable (e.g. "T1562.008") — this is the **effective ID** used
- `name` — full technique name
- `tactic` — ATT&CK tactic
- `explanation` — why this event maps to this technique
- `reference` — MITRE ATT&CK URL

**Covered techniques:** T1078, T1078.004, T1098, T1098.001, T1562.001, T1562.007, T1562.008, T1580, T1619, T1087.004, T1530, plus more.

**Covered tactics:** Initial Access, Persistence, Privilege Escalation, Defense Evasion, Discovery, Exfiltration.

`map_cloudtrail_events(events)` returns: total counts, per-technique aggregates with event_count, full mapped_events list, unmapped_suspicious_events list.

---

### 5.9 `backend/mitre/coverage.py`

Builds a tactic×technique coverage matrix.

**Inputs:**
- `MITRE_MAPPING` from `attack_mapper.py` — the technique catalogue
- `incidents` table — counts per `mitre_technique_id`
- Optionally `groups.json` — a group's known technique set

**Output per cell:** `technique_id`, `technique_name`, `tactic`, `reference`, `detection_count`, `covered` (bool), `in_group_scope` (bool|None), `group_gap` (bool|None)

**Group overlay logic:** When `?group=APT29` is passed:
- Marks each cell with `in_group_scope=True` if the technique is in that group's list
- `group_gap=True` if `in_group_scope` AND NOT `covered`
- Returns `group_coverage` stats and a `gaps` list

**Tactic ordering:** Follows ATT&CK kill-chain sequence.

---

### 5.10 `backend/attribution/groups.json`

8 threat groups, each with:
- `id`, `aliases`, `origin`, `description`
- `techniques` — list of MITRE ATT&CK technique IDs (10-16 each, all cloud/AWS-relevant)

Groups: APT29, APT28, Lazarus, FIN7, APT41, Scattered Spider, LAPSUS$, TeamTNT

---

### 5.11 `backend/attribution/attributor.py`

`attribute(observed_technique_ids)` — Jaccard similarity scoring:
```
score = |observed ∩ group_techniques| / |observed ∪ group_techniques|
```
Returns ranked list with: `group_id`, `aliases`, `origin`, `description`, `jaccard_score`, `overlap_pct`, `matched_techniques`, `missing_techniques`, plus a disclaimer.

Groups JSON is cached after first read (`_GROUPS_CACHE`).

---

### 5.12 `backend/attribution/campaigns.py`

`build_campaigns()`:
1. Loads all incidents from DB
2. For each pivot type (`source_ip`, `username`): groups incidents by pivot value, sorts chronologically, applies 6-hour sliding window (`WINDOW_HOURS = 6`)
3. Emits campaigns with ≥ 2 incidents
4. Deduplicates campaigns whose incident-ID sets match under both pivot types

Each campaign:
- `campaign_id` — 16-hex SHA-256 of (pivot_type, pivot_value, start_time)
- `pivot_type`, `pivot_value`
- `incidents` — attack chain, oldest first
- `technique_ids` — unique MITRE IDs across campaign
- `top_attribution` — highest Jaccard group
- `all_attributions` — top 5 ranked groups
- `likely_next_techniques` — top-group TTPs not yet observed
- `disclaimer` — attribution disclaimer text

---

### 5.13 `backend/honeytoken/honeytoken.py`

**`add_honeytoken(token_type, token_value, label)`** — Inserts into `honeytokens` table. Valid types: `access_key_id`, `iam_username`, `bucket_name`.

**`list_honeytokens()`** — Returns all rows.

**`delete_honeytoken(id)`** — Deletes by PK, returns bool.

**`is_honeytoken(event)`** — Checks three fields in a CloudTrail event dict:
1. `event["access_key_id"]` or `event["user_identity_access_key_id"]` → matches `access_key_id` tokens
2. `event["username"]` → matches `iam_username` tokens
3. `event["request_parameters"]["bucketName"]` → matches `bucket_name` tokens

Builds lookup sets from `list_honeytokens()` on each call. Returns matched token row or None.

---

### 5.14 `backend/intel_quality/quality.py`

**Quality score formula (0.0–1.0):**
```
score = reliability × 0.40 + freshness × 0.30 + ever_matched × 0.30
```

- `reliability` — from `source_reputation` table (default 0.5)
- `freshness` — `0.5^(days_since_last_seen / 30)` — halves every 30 days. Today=1.0, 30d=0.5, 60d=0.25
- `ever_matched` — 1.0 if indicator appears in any `incidents.matched_indicator`, else 0.0

**Labels:** GOOD ≥ 0.70, FAIR 0.40–0.69, BAD < 0.40

`get_intel_quality_report()` calls `sync_source_ioc_counts()` first, then scores every IOC, aggregates per-source stats.

---

### 5.15 `backend/database/db.py`

SQLAlchemy engine using `mysql+pymysql` connection string from env vars.

**Key functions:**

| Function | Description |
|---|---|
| `save_iocs(indicators)` | INSERT IGNORE, returns rows inserted |
| `get_all_iocs()` | All IOCs, datetimes serialized to ISO strings |
| `save_incidents(incidents)` | SHA-256 dedup, computes risk_score, INSERT IGNORE |
| `get_all_incidents()` | Includes feedback column |
| `update_incident(id, status, notes)` | Validates status, writes history row |
| `get_incident_history(id)` | Status change audit log |
| `get_dashboard_stats()` | Aggregate counts for dashboard |
| `save_honeytoken_ioc(source_ip)` | INSERT IGNORE into iocs with source='Honeytoken', CRITICAL, conf=95 |
| `get_source_reliability(source)` | Returns float 0.0-1.0, default 0.5 |
| `set_incident_feedback(id, feedback)` | Writes feedback, adjusts reliability (+0.05 TP, -0.10 FP, clamped 0-1) |
| `get_all_source_reputations()` | All source_reputation rows |
| `sync_source_ioc_counts()` | Recounts IOCs per source, upserts total_iocs |

---

### 5.16 `backend/utils/risk_scoring.py`

**Formula:**
```
score = severity_component (40%) + ioc_component (30%) + context_bonus (30%)
```
- `severity_component` = SEVERITY_SCORES[severity] × 0.40
- `ioc_component` = (raw_confidence × source_reliability) × 0.30 if has_ioc_match, else × 0.10
- `context_bonus` = 30.0 if event in HIGH_IMPACT_EVENTS, 15.0 if HIGH/CRITICAL, else 5.0

`ioc_source` parameter: looks up `source_reliability` from DB via `get_source_reliability()`. Import is deferred (inside function) to avoid circular import at startup.

`explain_risk_score()` returns dict with `risk_score`, `severity`, `source_reliability`, `factors` (human-readable list).

---

## 6. Frontend — Detailed

### 6.1 `frontend/src/services/api.ts`

Axios instance with `baseURL = "http://127.0.0.1:5000"`, timeout 120s.

**All TypeScript interfaces:**
- `Finding` — AWS scanner finding
- `CloudTrailEvent` — CloudTrail event with classification fields
- `IOC` — stored indicator
- `CorrelationAlert` — IOC match alert
- `MITRETechnique` — unique technique with event_count
- `MappedEvent` — CloudTrail event with MITRE annotations
- `Incident` — full incident record including feedback field
- `TimelineEntry` — attack timeline entry
- `DashboardStats` — dashboard aggregate stats
- `CoverageCell` — heat-map matrix cell
- `CoverageReport` — full coverage response
- `SourceStat` — per-source reputation stats
- `ScoredIOC` — IOC with quality fields
- `IntelQualityReport` — full quality report
- `AttributionGroup` — Jaccard-scored group
- `CampaignIncident` — incident within a campaign
- `Campaign` — full campaign with attribution
- `Honeytoken` — registered honeytoken

**All API functions:** `checkBackend`, `getDashboardStats`, `runAWSScan`, `analyzeCloudTrail`, `collectIOCs`, `getIOCs`, `correlateThreats`, `getMITREMappings`, `getIncidents`, `syncIncidents`, `updateIncident`, `getIncidentHistory`, `getTimeline`, `getRecommendations`, `getCoverage`, `getIntelQuality`, `submitFeedback`, `getCampaigns`, `getAttribution`, `getHoneytokens`, `createHoneytoken`, `deleteHoneytoken`

---

### 6.2 `frontend/src/App.tsx`

Single-page app with 10 sidebar navigation items:

| Page ID | Label | Component |
|---|---|---|
| dashboard | Dashboard | `Dashboard.tsx` |
| intelligence | Threat Intelligence | `ThreatIntelligence.tsx` |
| aws | AWS Security Findings | `AWSFindings.tsx` |
| incidents | Incident Monitoring | `IncidentMonitoring.tsx` |
| mitre | MITRE ATT&CK | `MITREAnalysis.tsx` |
| response | Incident Response | `IncidentResponse.tsx` |
| campaigns | 🎯 Campaigns | `Campaigns.tsx` |
| honeytokens | 🍯 Honeytokens | `Honeytokens.tsx` |
| intel-quality | 📊 Intel Quality | `IntelQuality.tsx` |
| coverage | 🗺 Coverage Map | `Coverage.tsx` |

---

### 6.3 `frontend/src/App.css`

Complete dark-theme design system. Key CSS classes:
- `.app-container`, `.sidebar`, `.sidebar-brand`, `.sidebar-nav`, `.nav-btn`, `.nav-btn-active`
- `.main-content`, `.page-header`, `.page-header-actions`
- `.stats-grid`, `.stat-card` (variants: `.critical`, `.high`, `.medium`, `.ok`)
- `.section-card`, `.table-wrapper`, `.table-scroll`
- `.badge`, `.badge-critical`, `.badge-high`, `.badge-medium`, `.badge-low`, `.badge-info`
- `.badge-open`, `.badge-investigating`, `.badge-resolved`, `.badge-suspicious`, `.badge-normal`
- `.filters-bar`, `.filter-input`, `.filter-select`
- `.loading-state`, `.empty-state`, `.error-state`
- `.message-banner`, `.message-success`, `.message-error`
- `.chart-card`, `.detail-panel`, `.detail-row`, `.detail-label`, `.detail-value`
- `.risk-score`, `.risk-high`, `.risk-medium`, `.risk-low`
- `.mitre-link`, `.timeline-entry`, `.steps-list`, `.aws-command`

---

### 6.4 Frontend Pages

**`Dashboard.tsx`**
- Loads: `getDashboardStats()` (DB stats), `runAWSScan()`, `analyzeCloudTrail()`
- Displays: 8 stat cards (AWS findings, events analyzed, suspicious events, stored IOCs, IOC correlations, total incidents, open incidents, investigating)
- Two Recharts BarCharts: AWS finding severity distribution, incident severity distribution
- Recent CloudTrail events table (last 8)

**`ThreatIntelligence.tsx`**
- Loads: `getIOCs()` on mount
- Actions: Collect from OTX (`POST /collect-iocs`), Run Correlation (`GET /correlate`)
- Displays: Stats (total, IP count, domain/hostname, URL, hash, threat matches)
- Correlation alerts table (shown when alerts > 0)
- IOC table with search + type filter, severity badge, first_seen date
- Up to 60 IOC sources collected

**`AWSFindings.tsx`**
- Loads: `runAWSScan()` on mount + on button click
- Displays: 4 stat cards, findings table with expand/collapse rows
- Expanded row shows: `explanation` and `remediation` fields
- Filters: search input + severity dropdown

**`IncidentMonitoring.tsx`**
- Loads sequentially: `analyzeCloudTrail()` THEN `correlateThreats()` (sequential to avoid throttle)
- Displays: 5 stat cards, IOC correlation alerts table (priority), CloudTrail events table
- Filters: event filter (ALL/SUSPICIOUS/FAILED_AUTH/NORMAL), search, event source
- Failed auth events get `badge-critical`, suspicious get `badge-suspicious`

**`MITREAnalysis.tsx`**
- Loads: `getMITREMappings()` on mount
- Displays: stats, technique table with tactic filter
- Click technique → shows drill-down table of individual events
- ATT&CK reference links, tactic colour coding, disclaimer

**`IncidentResponse.tsx`**
- Loads: `getIncidents()` on mount
- Actions: Sync Detections (`POST /incidents/sync`), Refresh
- Displays: 4 stat cards (total, open, investigating, resolved)
- Incident table with risk score column, status badge, severity badge
- Click Investigate → detail panel showing: evidence, risk score, detection reason, matched IOC, MITRE technique
- Response recommendations loaded from `GET /recommendations/<event_name>`
- Status update form (dropdown + textarea) + Save
- Status history loaded from `GET /incidents/<id>/history`

**`Campaigns.tsx`**
- Loads: `getCampaigns()` on mount
- Displays: 5 stat cards, accordion campaign cards
- Each card header: campaign_id, pivot type, duration, pivot value, top attribution group
- Expanded: left column = attack chain timeline (vertical spine with severity dots), right column = attribution bars + observed technique tags + predicted next technique tags (highlighted)
- Attribution bars: horizontal Recharts BarChart, top match in red
- Attribution disclaimer in a left-bordered info box
- Detail loaded from `GET /attribution/<campaign_id>` on first expand

**`Honeytokens.tsx`**
- Loads: `getHoneytokens()` and `getIncidents()` on mount
- Registration form: type selector (Access Key ID / IAM Username / S3 Bucket Name), value input, label input
- Token list table with Delete button
- Triggered incidents table (filtered from incidents where title/description contains "honeytoken")
- Explanation of how honeytoken detection works

**`IntelQuality.tsx`**
- Loads: `getIntelQuality()` and `getIncidents()` on mount
- 4-tab layout: Overview, Sources, Indicators, Feedback
- Overview: Quality donut (Recharts PieChart, GOOD/FAIR/BAD), hit-rate bar chart per source
- Sources: table with inline reliability mini-bar, hits, false_positives, hit_rate, label counts
- Indicators: table with quality label badge, quality score %, freshness bar, reliability bar; search + label filter; capped at 200 rows
- Feedback: IOC-matched incidents with ✓ TP / ✗ FP buttons; on click calls `PUT /incidents/<id>/feedback`; buttons show recorded verdict after submission

**`Coverage.tsx`**
- Loads: `getCoverage()` on mount, re-loads with group parameter on dropdown change
- Adversary dropdown: populated from `available_groups` in response
- Heat map: horizontal scroll, tactic columns, technique cells stacked vertically
- Cell colour: dark grey (not covered) → red gradient (1 → 5+ detections)
- Cell border: amber = group gap, green = scope + covered, dark red = covered
- Click cell → floating detail panel (bottom-right) with technique ID, name, tactic, detection count, group scope status, ATT&CK link
- Gaps table: when group selected, shows all uncovered group techniques with ATT&CK links
- Coverage stats: total/covered/pct + group-specific stats when group selected

---

## 7. Simulation Scripts

### `simulate/simulate_attack.py`

Simulates a 5-step AWS attack chain. Default is dry-run (prints only). Requires `--execute` for real AWS calls.

**Steps:**
1. `iam.create_user("sim-user")` — T1136.003
2. `iam.attach_user_policy` AdministratorAccess — T1098
3. `iam.create_access_key("sim-user")` — T1098.001
4. 3× `s3.head_bucket(nonexistent-bucket)` → expected 404 — T1580
5. `ec2.create_security_group("sim-open-sg")` + authorize TCP 22 from 0.0.0.0/0 — T1562.007

`--cleanup` reverses all steps in dependency order.

Required IAM permissions for the executing user: `iam:CreateUser`, `iam:DeleteUser`, `iam:AttachUserPolicy`, `iam:DetachUserPolicy`, `iam:CreateAccessKey`, `iam:DeleteAccessKey`, `iam:ListAccessKeys`, `ec2:CreateSecurityGroup`, `ec2:DeleteSecurityGroup`, `ec2:AuthorizeSecurityGroupIngress`, `ec2:RevokeSecurityGroupIngress`, `ec2:DescribeSecurityGroups`

### `simulate/seed_demo_ioc.py`

Detects caller's public IP via `api.ipify.org` and inserts it into the `iocs` table as `source='Demo', severity='HIGH', confidence=85`. Used to generate a live correlation hit for demonstration.

`--cleanup` removes the Demo IOC.

Run as: `python -m simulate.seed_demo_ioc` from project root.

---

## 8. Migration Script

### `migrate_incidents.py`

Idempotent — safe to run multiple times. Creates/updates:
1. `incidents` table: adds 13 columns if missing (incident_key through feedback)
2. Adds UNIQUE KEY on `incident_key`
3. Creates `honeytokens` table if missing
4. Creates `source_reputation` table if missing

Run with: `venv\Scripts\python.exe migrate_incidents.py`

---

## 9. How to Run

### Prerequisites
- Python 3.11, Node.js 18+, MySQL 8, AWS CLI configured, AlienVault OTX account

### Backend
```powershell
cd "Cloud_Threat EL"
.\venv\Scripts\Activate.ps1
# Install deps if needed:
pip install -r requirements.txt
# Run migration:
.\venv\Scripts\python.exe migrate_incidents.py
# Start Flask:
.\venv\Scripts\python.exe -m flask --app backend.app run --host 127.0.0.1 --port 5000
```

### Frontend
```powershell
cd frontend
npm install
npm run dev
# Open: http://localhost:5173
```

### Demo workflow
1. Open Dashboard → Refresh Data (runs AWS scan + CloudTrail analysis)
2. Threat Intelligence → Collect from OTX (populates IOC table)
3. Threat Intelligence → Run Correlation (matches IPs)
4. Incident Response → Sync Detections (runs all detection rules, saves incidents)
5. Coverage Map → select APT29 from dropdown (shows gap analysis)
6. Intel Quality → Feedback tab → mark incidents TP/FP
7. Campaigns → opens automatically when incidents with shared IPs exist

---

## 10. Key Architectural Decisions

### Throttle protection
CloudTrail `LookupEvents` allows ~1 req/s. The analyzer uses a double-checked locking pattern: `_fetch_lock` serializes concurrent fetches, and a 60-second TTL cache means all routes share one result per minute. The frontend's `IncidentMonitoring.tsx` calls endpoints sequentially (not `Promise.all`) to ensure the cache is populated before the second request.

### Deduplication
- IOCs: `INSERT IGNORE` on `UNIQUE KEY (indicator, source)`
- Incidents: SHA-256 of `(event_name, source_ip, matched_indicator)` as `incident_key`, `INSERT IGNORE` on `UNIQUE KEY (incident_key)`

### Risk scoring with feedback loop
`risk_scoring.py` uses `source_reliability` from the DB as a multiplier on IOC confidence. Each TP/FP feedback adjusts reliability ±0.05/0.10, so incidents from low-quality sources have lower risk scores automatically.

### Honeytoken fires on failed calls
The honeytoken check in `aws_detection.py` runs before the `if error_code: continue` guard. Even an `AccessDenied` response proves an attacker tried to use the credential. The source IP is simultaneously inserted into the IOC table as CRITICAL/confidence=95.

### No destructive automated remediation
The platform is read-only toward AWS (except the simulation script). All response recommendations are advisory only. `aws_command` examples are shown as strings, never executed.

---

## 11. Known Limitations

- IOC correlation is IP-only. Domain, URL, and hash correlation are not implemented.
- CloudTrail `LookupEvents` returns max 90 days of events and is rate-limited (1 req/s).
- Risk scores are rule-based, not ML-based.
- No authentication on the web dashboard.
- The `source_reputation` table is populated only when analyst feedback is submitted; new sources start with reliability=0.5.
- Campaign grouping requires incidents in the DB (synced via Incident Response page).
- Coverage heat map shows zero coverage until at least one incident with a MITRE technique ID is synced.

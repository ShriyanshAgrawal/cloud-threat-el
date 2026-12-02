# AWS Cloud Threat Intelligence and Security Monitoring Platform

A full-stack academic project that integrates AWS security scanning, CloudTrail log analysis, external threat intelligence, IOC correlation, behavioral detection, MITRE ATT&CK mapping, and incident response into a single web-based security operations dashboard.

---

## Problem Statement

Cloud environments are complex and constantly changing. Security teams need a unified view of AWS resource misconfigurations, suspicious API activity, external threat indicators, and ongoing incidents. This platform demonstrates how those signals can be collected, correlated, and presented in an actionable security dashboard.

---

## Objectives

1. Scan AWS resources for security misconfigurations (S3, IAM, EC2, CloudTrail).
2. Retrieve and analyze recent CloudTrail management events.
3. Collect external threat intelligence from AlienVault OTX.
4. Correlate CloudTrail source IPs against stored IOC indicators.
5. Apply behavioral detection rules to flag suspicious AWS activity.
6. Map detected events to MITRE ATT&CK techniques.
7. Manage security incidents through an investigation workflow.
8. Score and explain detected risks using a transparent rule-based system.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     React Frontend (Vite)                   │
│  Dashboard | Threat Intel | AWS Findings | MITRE | IR       │
└──────────────────────┬──────────────────────────────────────┘
                       │  HTTP (Axios)
┌──────────────────────▼──────────────────────────────────────┐
│                    Flask REST API (Python)                   │
│   /dashboard | /scan | /analyze-logs | /iocs | /correlate   │
│   /mitre | /incidents | /incidents/sync | /timeline         │
└──┬────────────┬──────────────┬──────────────┬───────────────┘
   │            │              │              │
   ▼            ▼              ▼              ▼
AWS SDK     AlienVault      MySQL DB     Detection Engine
(Boto3)       OTX API     (SQLAlchemy)  MITRE Mapper
   │                                    Risk Scorer
   ▼
AWS Services:
  CloudTrail | IAM | S3 | EC2 | Security Groups
```

---

## Technology Stack

| Layer       | Technology                        |
|-------------|-----------------------------------|
| Frontend    | React 19, TypeScript, Vite, Axios |
| Charts      | Recharts                          |
| Backend     | Python 3.11, Flask 3              |
| AWS SDK     | Boto3                             |
| Database    | MySQL 8, SQLAlchemy 2             |
| Threat Intel| AlienVault OTX                    |
| Framework   | MITRE ATT&CK                      |

---

## Module Descriptions

### AWS Security Scanner (`backend/aws_scanner/`)
Checks S3 buckets for public access misconfigurations, IAM users for missing MFA and stale access keys, EC2 security groups for overly permissive inbound rules, and CloudTrail for disabled logging. Each finding includes severity, explanation, and remediation steps.

### CloudTrail Analyzer (`backend/log_analysis/cloudtrail_analyzer.py`)
Retrieves the last 24 hours of CloudTrail management events. Classifies events as normal, suspicious, or failed-authentication. Does not flag routine read-only API calls (Describe*, List*, Get*).

### IOC Collector (`backend/threat_intelligence/ioc_collector.py`)
Fetches indicators from AlienVault OTX subscribed pulses. Derives severity from pulse tags and stores indicators in MySQL, skipping duplicates.

### Threat Correlator (`backend/correlation/threat_correlator.py`)
Normalizes CloudTrail source IP addresses and compares them against stored IPv4/IPv6 indicators. Returns alerts only when an actual match is found.

### Behavioral Detection (`backend/detection/aws_detection.py`)
Applies a rule set to CloudTrail events. Each rule defines a severity, category, and explanation. Failed API calls are excluded (the action was not completed). Each finding includes a risk score from the Risk Scoring module.

### MITRE ATT&CK Mapper (`backend/mitre/attack_mapper.py`)
Maps CloudTrail event names to MITRE ATT&CK techniques. Returns technique ID, sub-technique, name, tactic, explanation, and reference URL. Includes 20+ technique mappings across Initial Access, Persistence, Privilege Escalation, Defense Evasion, Discovery, and Exfiltration.

### Risk Scoring (`backend/utils/risk_scoring.py`)
Rule-based scoring (0–100) using: severity base (40%), IOC confidence (30%), event impact context (30%). Scores are fully explainable via `explain_risk_score()`.

### Incident Response (`backend/database/db.py`, `backend/detection/response_recommendations.py`)
Saves incidents to MySQL using SHA-256 deduplication keys. Tracks status (Open / Investigating / Resolved) and records all status changes in `incident_history`. Each incident links to response recommendations and MITRE mappings.

---

## Database Design

### `iocs`
| Column | Type | Description |
|--------|------|-------------|
| id | INT PK | Auto-increment |
| indicator | VARCHAR(255) | Indicator value |
| indicator_type | VARCHAR(50) | IPv4, domain, URL, etc. |
| source | VARCHAR(100) | OTX pulse name |
| severity | VARCHAR(30) | CRITICAL/HIGH/MEDIUM/LOW |
| confidence | INT | 0–100 |
| first_seen / last_seen | DATETIME | Timestamps |

### `incidents`
| Column | Type | Description |
|--------|------|-------------|
| id | INT PK | Auto-increment |
| incident_key | VARCHAR(64) UNIQUE | SHA-256 dedup key |
| title | VARCHAR(500) | Human-readable title |
| event_name | VARCHAR(200) | CloudTrail event |
| username / source_ip | VARCHAR | Actor info |
| severity | VARCHAR(30) | Detection severity |
| description | TEXT | Detection reason |
| matched_indicator | VARCHAR(500) | IOC that matched |
| mitre_technique_id/name | VARCHAR | MITRE mapping |
| status | VARCHAR(50) | Open/Investigating/Resolved |
| investigation_notes | TEXT | Analyst notes |
| risk_score | FLOAT | 0–100 calculated score |
| created_at | TIMESTAMP | Creation time |

### `incident_history`
| Column | Description |
|--------|-------------|
| incident_id | FK to incidents |
| previous_status / new_status | Status transition |
| investigation_notes | Notes at time of change |
| changed_at | Timestamp |

---

## API Documentation

| Method | Route | Description |
|--------|-------|-------------|
| GET | `/` | Health check |
| GET | `/dashboard` | Aggregate DB statistics |
| GET | `/scan` | Run AWS security scan |
| GET | `/analyze-logs?hours=24` | Analyze CloudTrail events |
| POST | `/collect-iocs` | Collect OTX indicators |
| GET | `/iocs?type=IPv4` | Retrieve stored IOCs |
| GET | `/correlate` | Correlate events vs IOCs |
| GET | `/mitre` | MITRE ATT&CK mappings |
| GET | `/incidents?status=Open` | List incidents |
| POST | `/incidents/sync` | Run detection + save incidents |
| PUT | `/incidents/<id>` | Update incident status/notes |
| GET | `/incidents/<id>/history` | Status change history |
| GET | `/timeline` | Attack timeline |
| GET | `/recommendations/<event>` | Response steps for event |

---

## Installation

### Prerequisites
- Python 3.11
- Node.js 18+
- MySQL 8
- AWS CLI configured with credentials
- AlienVault OTX account (free) for API key

### 1. Clone or open the project
```
cd "Cloud_Threat EL"
```

### 2. Create and activate the virtual environment
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### 3. Install Python dependencies
```
pip install -r requirements.txt
```

### 4. Configure environment variables
Copy `.env` and fill in your values:
```
DB_USER=root
DB_PASSWORD=yourpassword
DB_HOST=localhost
DB_NAME=threat_intelligence

AWS_REGION=ap-south-1

OTX_API_KEY=your_otx_key_here
```

### 5. Create the MySQL database
```sql
CREATE DATABASE threat_intelligence;
```
Then run the migration to create/update tables:
```
.\venv\Scripts\python.exe migrate_incidents.py
```

### 6. Configure AWS credentials
```
aws configure
```
Provide your Access Key ID, Secret Access Key, and default region.

### 7. Run the backend
```powershell
.\venv\Scripts\python.exe -m flask --app backend.app run --host 127.0.0.1 --port 5000
```

### 8. Run the frontend
```powershell
cd frontend
npm install
npm run dev
```
Open http://localhost:5173 in your browser.

---

## AWS IAM Permissions Required

The IAM user or role used by this platform needs the following read permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cloudtrail:LookupEvents",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketAcl",
        "s3:GetBucketVersioning",
        "iam:ListUsers",
        "iam:ListAccessKeys",
        "iam:ListAttachedUserPolicies",
        "iam:ListMFADevices",
        "iam:GetAccountPasswordPolicy",
        "ec2:DescribeSecurityGroups"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## Environment Variables

| Variable | Description |
|----------|-------------|
| `DB_USER` | MySQL username |
| `DB_PASSWORD` | MySQL password |
| `DB_HOST` | MySQL host (usually `localhost`) |
| `DB_NAME` | Database name (`threat_intelligence`) |
| `AWS_REGION` | AWS region (e.g. `ap-south-1`) |
| `OTX_API_KEY` | AlienVault OTX API key |

---

## Limitations

- CloudTrail `LookupEvents` returns events from the last 90 days and is rate-limited.
- The platform is a monitoring and investigation tool. It does not automatically remediate misconfigurations.
- IOC correlation is limited to IP address matching. URL and domain correlation requires additional implementation.
- Risk scores are rule-based estimates, not machine-learning predictions.

---


---

## Author

Academic project — AWS Cloud Threat Intelligence and Security Monitoring Platform.

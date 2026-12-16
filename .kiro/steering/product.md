---
inclusion: always
---
# Product
mscan scans an AWS account with CIS-mapped checks (S3, IAM, EC2, VPC, RDS, CloudTrail), computes a
weighted posture score, and fixes selected findings only after a named human approves. Every fix is
snapshotted, verified by rescanning, reversible and recorded in a hash-chained audit log. A CloudTrail
poller detects configuration drift. Reports (HTML/PDF), an evaluation against seeded ground truth, and an
offline moto demo are included. Course project; single account, sandbox use.

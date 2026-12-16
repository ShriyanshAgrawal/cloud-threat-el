# Evaluation

Generated 2026-12-16 by `python -m eval.render_doc` from `demo/.run/results`. Do not edit the results by hand: rerun the evaluation and regenerate.

**Backend for these results: `moto`.**

## Detection accuracy

|  | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| `overall` | 11 | 0 | 0 | 16 | 100.0% | 100.0% | 100.0% |

### By case type

|  | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| `compliant` | 0 | 0 | 0 | 5 | n/a | n/a | n/a |
| `decoy` | 0 | 0 | 0 | 6 | n/a | n/a | n/a |
| `misconfig` | 8 | 0 | 0 | 2 | 100.0% | 100.0% | 100.0% |
| `near_miss` | 3 | 0 | 0 | 3 | 100.0% | 100.0% | 100.0% |

### By source

|  | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| `seeded` | 9 | 0 | 0 | 14 | 100.0% | 100.0% | 100.0% |
| `synthetic` | 2 | 0 | 0 | 2 | 100.0% | 100.0% | 100.0% |

### By service

|  | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| `ec2` | 3 | 0 | 0 | 9 | 100.0% | 100.0% | 100.0% |
| `iam` | 2 | 0 | 0 | 3 | 100.0% | 100.0% | 100.0% |
| `s3` | 6 | 0 | 0 | 4 | 100.0% | 100.0% | 100.0% |

### By check

|  | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| `ec2.sg_no_all_traffic` | 1 | 0 | 0 | 2 | 100.0% | 100.0% | 100.0% |
| `ec2.sg_no_open_db_ports` | 0 | 0 | 0 | 1 | n/a | n/a | n/a |
| `ec2.sg_no_open_rdp` | 1 | 0 | 0 | 3 | 100.0% | 100.0% | 100.0% |
| `ec2.sg_no_open_ssh` | 1 | 0 | 0 | 3 | 100.0% | 100.0% | 100.0% |
| `iam.unused_credentials` | 2 | 0 | 0 | 2 | 100.0% | 100.0% | 100.0% |
| `iam.user_mfa` | 0 | 0 | 0 | 1 | n/a | n/a | n/a |
| `s3.bucket_policy_no_star` | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 100.0% |
| `s3.public_access_block` | 3 | 0 | 0 | 1 | 100.0% | 100.0% | 100.0% |
| `s3.versioning` | 2 | 0 | 0 | 2 | 100.0% | 100.0% | 100.0% |

### Cases where the result differs from the expectation

None. Every case matched its expectation.

Cases excluded from the counts (ERROR, NA or unscanned): 0.

## Remediation and timing

| Metric | Value |
|---|---|
| Plans created | 4 |
| Plans executed | 3 |
| Plans verified | 3 |
| Success rate | 100.0% |
| Regression rate | 0.0% |
| Tool time per fix, mean (s) | 6.78 |
| End-to-end time per fix, mean (s) | 12.29 |
| Scan time over 2 runs (s) | 3.56 ± 0.021 |

Manual versus tool: no manual timings recorded yet. Record timings in `eval/manual_times.csv` to fill this in.

## Prowler comparison

Not run. Save Prowler JSON in `eval/prowler_output/` and run `python -m eval.compare_prowler`.

## Limitations

- **These results come from moto, not AWS.** Scan and fix timings measure a local emulator and are not representative of real AWS latency. moto also differs from AWS in behaviour (for example it does not enable Block Public Access on new buckets).
- **The ground truth is self-authored.** The same people wrote the checks and the expected results, so agreement shows the checks do what the authors intended, not that the authors' expectations are right. A perfect score on a small, hand-built set is not evidence of accuracy on real accounts.
- **Single account, single region.** Nothing here measures behaviour across accounts, organisations or many regions.
- **Small sample.** The set covers only the seeded S3, EC2 and IAM cases and the synthetic key-age boundaries. RDS, VPC and CloudTrail checks are not scored.
- Synthetic cases test the check logic on a crafted credential report, not an AWS-produced one.
- Checks with at least one scored case: `ec2.sg_no_all_traffic`, `ec2.sg_no_open_db_ports`, `ec2.sg_no_open_rdp`, `ec2.sg_no_open_ssh`, `iam.unused_credentials`, `iam.user_mfa`, `s3.bucket_policy_no_star`, `s3.public_access_block`, `s3.versioning`.

## Method

### Detection accuracy (`eval/evaluate.py`)

`simulate/seed_misconfigs.py --execute` creates resources named `mscan-demo-*` and
writes `simulate/ground_truth.json`: for each resource and check, the expected status
(FAIL, PASS or NA) and a case type:

- **misconfig**: a deliberate misconfiguration that should be flagged.
- **compliant**: a correctly configured resource that must not be flagged.
- **near_miss**: looks safe but is not (for example a public access block with two of
  four settings on), or sits one day inside a threshold.
- **decoy**: looks risky but is not covered by the check (for example a security group
  open on port 8080, an API-only user with no MFA, a bucket policy naming one account).

Boundary cases that AWS cannot create, such as an access key unused for 44 versus 46
days, are marked `source: synthetic`. They run the real check against a hand-built
credential report (`eval/synthetic.py`).

Scoring per (resource, check) case:

| Expected | Scan says FAIL | Scan says PASS | Scan says NA | ERROR or unscanned |
|---|---|---|---|---|
| FAIL | TP | FN | FN | FN |
| PASS | FP | TN | excluded | excluded |
| NA | FP | TN | TN | excluded |

"Excluded" cases are listed but never counted as true negatives, so a check that errors
cannot raise the score. Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 is their
harmonic mean.

### Remediation and timing (`eval/benchmark.py`)

All values are derived from the `remediation_plans` and `audit_logs` tables.

- Success rate: plans with a VERIFIED event / plans that reached EXECUTED.
- Regression rate: plans whose rescan found a check on the same resource that was not
  failing in the original scan but fails now / plans that were verified or failed
  verification. Failures that already existed are not counted.
- Tool time: EXECUTING event to VERIFIED event. End-to-end time starts at PLANNED and
  includes the wait for human approval.
- Manual time: recorded by a person in `eval/manual_times.csv`.
- Scan time: mean and standard deviation over several scans.

### Prowler comparison (`eval/compare_prowler.py`)

Prowler is run by hand against the same account. The parser accepts OCSF-style and
legacy JSON, logs which it detected, and rejects any other layout. The comparison is by
resource: a resource counts for a tool if that tool reports at least one FAIL on it,
limited to services both tools reported.

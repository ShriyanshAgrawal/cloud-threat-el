# Evaluation

All numbers come from files under `eval/results/` (override with `RESULTS_DIR`). The
dashboard's Evaluation page reads them through `GET /api/evaluation/latest`.

## 1. Detection accuracy (`eval/evaluate.py`)

`simulate/seed_misconfigs.py --execute` creates resources named `mscan-demo-*` and writes
`simulate/ground_truth.json`: for each resource and check, the expected status. It also
creates compliant decoys that must not be flagged.

Scoring per (resource, check) pair, comparing the scan with the ground truth:

| | Expected FAIL | Expected PASS |
|---|---|---|
| Scan says FAIL | TP | FP |
| Scan says PASS | FN | TN |

Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 is their harmonic mean. A pair the scan
did not return is listed under `not_scanned`. If it was expected to FAIL it counts as a
FN. If it was expected to PASS and the scan returned ERROR, NA or nothing, it is left out
of the counts rather than credited as a TN. Results are broken down per service and per check in `metrics.json`.

    python -m eval.evaluate --scan-id <scan id> --ground-truth simulate/ground_truth.json

The ground truth covers only the seeded S3 and EC2 checks, so these metrics say nothing
about IAM, RDS, VPC or CloudTrail accuracy.

## 2. Remediation and timing (`eval/benchmark.py`)

All values are derived from the `remediation_plans` and `audit_logs` tables.

- Success rate: plans with a VERIFIED event / plans that reached EXECUTED.
- Regression rate: verified or failed-verify plans whose rescan found a check that was not
  failing in the original scan but fails now on the same resource / those plans.
  Failures that already existed are not counted.
- Tool time: EXECUTING event to VERIFIED event. End-to-end time starts at PLANNED and
  includes the human approval wait.
- Manual time: record how long a person takes for the same fix in `eval/manual_times.csv`
  (`fixer_id,manual_seconds,notes`). Until rows exist, the page shows "no manual timings".
- Scan time: mean and standard deviation over `--runs` scans.

        python -m eval.benchmark --runs 3

The benchmark refuses to scan unless `DEMO_BACKEND=moto` or `--allow-aws` is given.
`--skip-scan` computes only the database metrics. Timings on moto are not representative of
real AWS latency.

## 3. Prowler comparison (`eval/compare_prowler.py`)

Prowler is run by you, against the same account and region, and its JSON is saved in
`eval/prowler_output/`. Check the flags for your Prowler version first with
`prowler aws --help`; v4 uses `-M json-ocsf`, and newer versions may differ.

    prowler aws --region <region> -M json-ocsf -o eval/prowler_output
    python -m eval.compare_prowler --prowler eval/prowler_output/<file>.json --prowler-seconds <measured>

Both the legacy JSON layout and OCSF are read. Field names were written from Prowler's
documented formats and have not been checked against a real output file; confirm them on
your first run. The default comparison is by resource: a resource counts for a tool if that
tool reports at least one FAIL on it, restricted to services both tools reported. This is
coarse. For a check-level comparison pass `--check-map map.json`, a file of the form
`{"s3.versioning": ["<prowler check id>"]}`, which you fill in yourself.

## 4. Offline run

`python demo/run_demo.py` runs sections 1 and 2 against a local moto server and writes the
results to `demo/.run/results/`. It needs no AWS credentials.

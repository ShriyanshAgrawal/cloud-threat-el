# Security

## Safe account setup

- Use a dedicated sandbox account, never production. Set a budget alarm.
- Do not use root credentials. Use SSO or a profile with MFA, and keep keys out of the
  repository. `.env`, `snapshots/`, `mscan.db`, `reports/scan_*`, Prowler output and
  `simulate/ground_truth.json` are git-ignored because they hold account data.
- Create the two identities described in the README. The remediator role can only be assumed by the scanner user with MFA (STS AssumeRole with SerialNumber and TokenCode) and is capped by `iam/permission_boundary.json`. Temporary credentials live in memory only, are not used within 5 minutes of expiry, and are never replaced by the scanner identity.
- Run `mscan seed` as a dry run first. Seeding and cleanup use your own credentials, not
  the scanner or remediator.

## Remediation guardrails

A fix changes AWS only if all of these hold:

1. A plan exists with a stored dry-run diff.
2. A snapshot is taken immediately before the change.
3. A named approval exists and is under 30 minutes old. Tier-2 plans also need an explicit
   impact acknowledgement.
4. The resource name matches `ALLOWED_RESOURCE_PREFIXES` (or `--i-know-what-im-doing`),
   is not in `PROTECTED_RESOURCES`, and its live tags do not include `mscan:ignore=true`.
   Tags are read at plan time and again at execute time. If they cannot be read, the
   request is refused. The override flag does not bypass the tag or protected-list checks.
5. The plan is tier 1 or 2. Tier 3 (IAM changes, IMDSv2) is advisory and never executed.

Fixers are idempotent, the S3 TLS fixer merges with the existing bucket policy, and
rollback restores the snapshot.

## Audit log

The hash chain makes edits detectable: changing or deleting an entry breaks verification
at that entry. It is tamper-evident, not tamper-proof. Someone with write access to the
database could rewrite the whole chain. The latest hash is not anchored anywhere external.

## Known weaknesses

- **The API has no authentication.** It binds to 127.0.0.1, but anyone who can reach it can
  approve and execute plans, and the approver name is self-declared. Do not expose it.
- CORS is enabled for the dashboard. Do not put the API on a shared network.
- Snapshots hold resource configuration, including bucket policies, as plain files.
- The IAM policies are checked against the API calls the code makes under moto, not
  against live IAM.
- Drift detection depends on CloudTrail delivery and only covers listed event types.
- The security group fixer revokes open SSH/RDP rules without adding a replacement, which
  can lock out administrators. The Terraform snippet shows the replacement rule.
- The account-wide fixers (IAM password policy, EBS default encryption) cannot be scoped
  by name, and the executor refuses them unless the override flag is used.
- On real AWS the remediator is limited to nine S3 actions on `mscan-demo-*` buckets,
  ingress changes on security groups tagged `Name=mscan-demo-*`, and EBS default
  encryption; the permission boundary explicitly denies everything else, and fixers outside
  `AWS_ENABLED_FIXERS` are refused before any AWS call. These limits are checked by a local policy evaluator in the tests,
  not by live IAM.
- The moto demo mode accepts only loopback endpoints and dummy credentials, so it cannot
  reach AWS by mistake.

---
inclusion: fileMatch
fileMatchPattern: "**/remediation/**/*.py"
---
# Remediation safety rules (apply whenever remediation code is touched)

A fix may modify AWS only if ALL five conditions are true:
1. A remediation plan exists and a dry-run diff was produced and stored.
2. A snapshot of the previous configuration was stored (in the DB and under `snapshots/`)
   immediately before `apply()` is called.
3. A named human approval record exists in the `approvals` table and has not expired
   (30 minutes from `approved_at`).
4. The resource name matches ALLOWED_RESOURCE_PREFIXES (default "mscan-demo-") OR the operator
   passed an explicit override flag (`--i-know-what-im-doing`), AND the resource is not tagged
   `mscan:ignore=true`, AND the resource is not in PROTECTED_RESOURCES.
5. The plan's `risk_tier` is 1 or 2. Tier 3 is advisory only — the executor must refuse to run
   it and log the refusal to the audit chain.

## Fixer interface (every fixer must implement all six methods)

```python
def plan(self, ctx) -> RemediationPlan:    ...  # dry-run diff, no AWS writes
def snapshot(self, ctx) -> str:            ...  # returns snapshot_ref path
def apply(self, ctx) -> None:              ...  # the actual change — uses remediator session only
def verify(self, ctx) -> bool:             ...  # rescans only the affected resource
def rollback(self, ctx, snapshot_ref) -> None:  # restores from snapshot
def to_terraform(self) -> str:             ...  # Terraform HCL snippet
```

Fixers must be idempotent: calling `apply()` twice must produce the same end state.
Policy-merging fixers (e.g. S3 TLS bucket policy) must MERGE with the existing policy,
never overwrite it.

## Safety test requirements (every fixer needs tests for)

1. Execution is REFUSED without an approved plan → `ApprovalError` raised.
2. Execution is REFUSED if the resource name does not match the allowed prefix → `SafetyError`.
3. Execution is REFUSED if the resource is in PROTECTED_RESOURCES → `SafetyError`.
4. `apply()` called twice produces the same state (idempotency).
5. `rollback()` restores the exact configuration captured in the snapshot.
6. Tier 3 plans are never executed, only logged as advisory.

## Audit requirement

Every state change (PLANNED → PENDING_APPROVAL → APPROVED → EXECUTING → EXECUTED → VERIFIED,
and any FAILED or ROLLED_BACK transition) must write one row to `audit_logs` via
`mscan/audit/hashchain.py::append_audit()`. The `entry_hash` field must equal
SHA-256(prev_hash + canonical_json(entry)). The chain must be verifiable by `verify_chain()`.

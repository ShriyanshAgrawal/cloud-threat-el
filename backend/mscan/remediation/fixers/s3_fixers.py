"""S3 fixers. Tier 1, reversible, and fail closed.

Every read goes through read_or_absent: only the S3 error code that means "this
setting does not exist" is treated as absent. Any other failure (AccessDenied,
ExpiredToken, network, unexpected) raises, so a snapshot is never empty by accident
and nothing is changed. Each snapshot records the before-state explicitly (None means
"not configured") and snapshot_problem() rejects anything incomplete.
"""

from __future__ import annotations

import json
from typing import Any

from mscan.core.errors import RemediationError
from mscan.remediation.fixers._base import BaseFixer, read_or_absent

NO_PAB = frozenset({"NoSuchPublicAccessBlockConfiguration"})
NO_ENCRYPTION = frozenset({"ServerSideEncryptionConfigurationNotFoundError"})
NO_POLICY = frozenset({"NoSuchBucketPolicy"})
NOTHING_ABSENT: frozenset[str] = frozenset()

PAB_KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _require(fixer: BaseFixer, snapshot: Any) -> None:
    problem = fixer.snapshot_problem(snapshot)
    if problem:
        raise RemediationError(f"Rollback refused: incomplete snapshot ({problem}).")


class S3BlockPublicAccess(BaseFixer):
    KEY = "PublicAccessBlockConfiguration"

    def _s3(self):
        return self._client("s3")

    def _current(self) -> dict | None:
        s3 = self._s3()
        got = read_or_absent(
            lambda: s3.get_public_access_block(Bucket=self.resource_id), NO_PAB
        )
        return None if got is None else got[self.KEY]

    def plan_diff(self):
        before = self._current()
        return (
            before or {"PublicAccessBlock": "not configured"},
            {k: True for k in PAB_KEYS},
            [f"All public access to bucket '{self.resource_id}' will be blocked."],
        )

    def snapshot_current(self):
        return {self.KEY: self._current()}

    def snapshot_problem(self, snapshot):
        if not isinstance(snapshot, dict) or self.KEY not in snapshot:
            return f"missing '{self.KEY}'"
        cfg = snapshot[self.KEY]
        if cfg is None:
            return None  # recorded as genuinely not configured
        if not isinstance(cfg, dict) or any(
            not isinstance(cfg.get(k), bool) for k in PAB_KEYS
        ):
            return "public access block settings are incomplete"
        return None

    def apply(self):
        self._s3().put_public_access_block(
            Bucket=self.resource_id,
            PublicAccessBlockConfiguration={k: True for k in PAB_KEYS},
        )

    def verify(self):
        cfg = self._current()
        return cfg is not None and all(cfg.get(k) for k in PAB_KEYS)

    def rollback(self, snapshot: dict[str, Any]):
        _require(self, snapshot)
        cfg = snapshot[self.KEY]
        if cfg is None:
            self._s3().delete_public_access_block(Bucket=self.resource_id)
        else:
            self._s3().put_public_access_block(
                Bucket=self.resource_id,
                PublicAccessBlockConfiguration={k: cfg[k] for k in PAB_KEYS},
            )

    def to_terraform(self):
        return f'''resource "aws_s3_bucket_public_access_block" "{self.resource_id}" {{
  bucket = "{self.resource_id}"
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}}'''


class S3EnableVersioning(BaseFixer):
    """A bucket that never had versioning has no Status. S3 cannot return a bucket
    to that state, so rollback sets it to Suspended (no new versions are kept)."""

    def _s3(self):
        return self._client("s3")

    def _status(self) -> str | None:
        s3 = self._s3()
        got = read_or_absent(
            lambda: s3.get_bucket_versioning(Bucket=self.resource_id), NOTHING_ABSENT
        )
        return got.get("Status")

    def plan_diff(self):
        status = self._status()
        before = {"Status": status or "Disabled"}
        return before, {"Status": "Enabled"}, ["Versioning enables object recovery."]

    def snapshot_current(self):
        return {"Status": self._status()}

    def snapshot_problem(self, snapshot):
        if not isinstance(snapshot, dict) or "Status" not in snapshot:
            return "missing 'Status'"
        if snapshot["Status"] not in ("Enabled", "Suspended", None):
            return f"unexpected versioning status {snapshot['Status']!r}"
        return None

    def apply(self):
        self._s3().put_bucket_versioning(
            Bucket=self.resource_id,
            VersioningConfiguration={"Status": "Enabled"},
        )

    def verify(self):
        return self._status() == "Enabled"

    def rollback(self, snapshot: dict[str, Any]):
        _require(self, snapshot)
        status = snapshot["Status"] or "Suspended"
        self._s3().put_bucket_versioning(
            Bucket=self.resource_id, VersioningConfiguration={"Status": status}
        )

    def to_terraform(self):
        return f'''resource "aws_s3_bucket_versioning" "{self.resource_id}" {{
  bucket = "{self.resource_id}"
  versioning_configuration {{ status = "Enabled" }}
}}'''


class S3EnableDefaultEncryption(BaseFixer):
    KEY = "ServerSideEncryptionConfiguration"

    def _s3(self):
        return self._client("s3")

    def _current(self) -> dict | None:
        s3 = self._s3()
        got = read_or_absent(
            lambda: s3.get_bucket_encryption(Bucket=self.resource_id), NO_ENCRYPTION
        )
        return None if got is None else got[self.KEY]

    def plan_diff(self):
        before = self._current()
        return (
            before or {"DefaultEncryption": "not configured"},
            {"SSEAlgorithm": "AES256"},
            ["All new objects will be encrypted at rest."],
        )

    def snapshot_current(self):
        return {self.KEY: self._current()}

    def snapshot_problem(self, snapshot):
        if not isinstance(snapshot, dict) or self.KEY not in snapshot:
            return f"missing '{self.KEY}'"
        cfg = snapshot[self.KEY]
        if cfg is None:
            return None
        if not isinstance(cfg, dict) or not isinstance(cfg.get("Rules"), list):
            return "encryption configuration has no rules"
        return None

    def apply(self):
        self._s3().put_bucket_encryption(
            Bucket=self.resource_id,
            ServerSideEncryptionConfiguration={
                "Rules": [
                    {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
                ]
            },
        )

    def verify(self):
        return self._current() is not None

    def rollback(self, snapshot: dict[str, Any]):
        _require(self, snapshot)
        cfg = snapshot[self.KEY]
        if cfg is None:
            self._s3().delete_bucket_encryption(Bucket=self.resource_id)
        else:
            self._s3().put_bucket_encryption(
                Bucket=self.resource_id, ServerSideEncryptionConfiguration=cfg
            )

    def to_terraform(self):
        kind = "aws_s3_bucket_server_side_encryption_configuration"
        return (
            f'resource "{kind}" "{self.resource_id}" {{\n'
            f'  bucket = "{self.resource_id}"\n'
            "  rule { apply_server_side_encryption_by_default "
            '{ sse_algorithm = "AES256" } }\n'
            "}"
        )


class S3EnforceTLSPolicy(BaseFixer):
    """MERGE a Deny/non-TLS statement into the existing policy (no overwrite)."""

    _DENY_STMT = {
        "Sid": "DenyNonTLS",
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": None,  # filled at apply time
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }

    def _s3(self):
        return self._client("s3")

    def _policy_text(self) -> str | None:
        s3 = self._s3()
        got = read_or_absent(
            lambda: s3.get_bucket_policy(Bucket=self.resource_id), NO_POLICY
        )
        return None if got is None else got["Policy"]

    def plan_diff(self):
        text = self._policy_text()
        statements = json.loads(text).get("Statement", []) if text else []
        return (
            {
                "BucketPolicy": "present" if text else "none",
                "Statements": len(statements),
            },
            {"DenyNonTLS": "added", "Statements kept": len(statements)},
            ["Non-TLS requests to the bucket will be denied."],
        )

    def snapshot_current(self):
        return {"Policy": self._policy_text()}

    def snapshot_problem(self, snapshot):
        if not isinstance(snapshot, dict) or "Policy" not in snapshot:
            return "missing 'Policy'"
        text = snapshot["Policy"]
        if text is None:
            return None  # the bucket had no policy
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            return "stored policy is not valid JSON"
        if not isinstance(parsed, dict) or "Statement" not in parsed:
            return "stored policy has no statements"
        return None

    def _merged_policy(self):
        bucket = self.resource_id
        text = self._policy_text()  # raises on anything but "no policy"
        policy = (
            json.loads(text) if text else {"Version": "2012-10-17", "Statement": []}
        )
        statements = policy.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        # Remove any existing DenyNonTLS to avoid duplicates (idempotent)
        policy["Statement"] = [s for s in statements if s.get("Sid") != "DenyNonTLS"]
        stmt = dict(self._DENY_STMT)
        stmt["Resource"] = [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]
        policy["Statement"].append(stmt)
        return json.dumps(policy)

    def apply(self):
        self._s3().put_bucket_policy(
            Bucket=self.resource_id, Policy=self._merged_policy()
        )

    def verify(self):
        text = self._policy_text()
        if not text:
            return False
        statements = json.loads(text).get("Statement", [])
        return any(s.get("Sid") == "DenyNonTLS" for s in statements)

    def rollback(self, snapshot: dict[str, Any]):
        _require(self, snapshot)
        original = snapshot["Policy"]
        if original is None:
            self._s3().delete_bucket_policy(Bucket=self.resource_id)  # idempotent
        else:
            self._s3().put_bucket_policy(Bucket=self.resource_id, Policy=original)

    def to_terraform(self):
        return (
            f"# Merge into the aws_s3_bucket_policy for {self.resource_id}\n"
            "# Statement: DenyNonTLS\n"
            "# Effect: Deny | Action: s3:* | Condition: aws:SecureTransport = false"
        )

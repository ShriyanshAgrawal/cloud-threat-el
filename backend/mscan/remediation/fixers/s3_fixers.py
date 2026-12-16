"""S3 fixers — tier 1, all reversible."""

from __future__ import annotations

import json
from typing import Any

from mscan.remediation.fixers._base import BaseFixer


class S3BlockPublicAccess(BaseFixer):
    def _s3(self):
        return self._client("s3")

    def plan_diff(self):
        try:
            before = self._s3().get_public_access_block(Bucket=self.resource_id)[
                "PublicAccessBlockConfiguration"
            ]
        except Exception:
            before = {}
        after = {
            k: True
            for k in [
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            ]
        }
        return (
            before,
            after,
            [f"All public access to bucket '{self.resource_id}' will be blocked."],
        )

    def snapshot_current(self):
        try:
            return self._s3().get_public_access_block(Bucket=self.resource_id)[
                "PublicAccessBlockConfiguration"
            ]
        except Exception:
            return {}

    def apply(self):
        self._s3().put_public_access_block(
            Bucket=self.resource_id,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )

    def verify(self):
        try:
            cfg = self._s3().get_public_access_block(Bucket=self.resource_id)[
                "PublicAccessBlockConfiguration"
            ]
            return all(cfg.values())
        except Exception:
            return False

    def rollback(self, snapshot: dict[str, Any]):
        if snapshot:
            self._s3().put_public_access_block(
                Bucket=self.resource_id,
                PublicAccessBlockConfiguration=snapshot,
            )
        else:
            self._s3().delete_public_access_block(Bucket=self.resource_id)

    def to_terraform(self):
        return f'''resource "aws_s3_bucket_public_access_block" "{self.resource_id}" {{
  bucket = "{self.resource_id}"
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}}'''


class S3EnableVersioning(BaseFixer):
    def _s3(self):
        return self._client("s3")

    def plan_diff(self):
        v = self._s3().get_bucket_versioning(Bucket=self.resource_id)
        before = {"Status": v.get("Status", "Disabled")}
        return before, {"Status": "Enabled"}, ["Versioning enables object recovery."]

    def snapshot_current(self):
        v = self._s3().get_bucket_versioning(Bucket=self.resource_id)
        return {"Status": v.get("Status", "Disabled")}

    def apply(self):
        self._s3().put_bucket_versioning(
            Bucket=self.resource_id,
            VersioningConfiguration={"Status": "Enabled"},
        )

    def verify(self):
        v = self._s3().get_bucket_versioning(Bucket=self.resource_id)
        return v.get("Status") == "Enabled"

    def rollback(self, snapshot: dict[str, Any]):
        status = snapshot.get("Status", "Suspended")
        self._s3().put_bucket_versioning(
            Bucket=self.resource_id,
            VersioningConfiguration={"Status": status if status else "Suspended"},
        )

    def to_terraform(self):
        return f'''resource "aws_s3_bucket_versioning" "{self.resource_id}" {{
  bucket = "{self.resource_id}"
  versioning_configuration {{ status = "Enabled" }}
}}'''


class S3EnableDefaultEncryption(BaseFixer):
    def _s3(self):
        return self._client("s3")

    def plan_diff(self):
        return (
            {},
            {"SSEAlgorithm": "AES256"},
            ["All new objects will be encrypted at rest."],
        )

    def snapshot_current(self):
        try:
            return self._s3().get_bucket_encryption(Bucket=self.resource_id)[
                "ServerSideEncryptionConfiguration"
            ]
        except Exception:
            return {}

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
        try:
            self._s3().get_bucket_encryption(Bucket=self.resource_id)
            return True
        except Exception:
            return False

    def rollback(self, snapshot: dict[str, Any]):
        if snapshot:
            self._s3().put_bucket_encryption(
                Bucket=self.resource_id,
                ServerSideEncryptionConfiguration=snapshot,
            )
        else:
            self._s3().delete_bucket_encryption(Bucket=self.resource_id)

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

    def _s3(self):
        return self._client("s3")

    _DENY_STMT = {
        "Sid": "DenyNonTLS",
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": None,  # filled at apply time
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }

    def plan_diff(self):
        return (
            {},
            {"DenyNonTLS": "added"},
            ["Non-TLS requests to the bucket will be denied."],
        )

    def snapshot_current(self):
        try:
            return {
                "Policy": self._s3().get_bucket_policy(Bucket=self.resource_id)[
                    "Policy"
                ]
            }
        except Exception:
            return {"Policy": None}

    def _merged_policy(self):
        bucket = self.resource_id
        try:
            policy = json.loads(self._s3().get_bucket_policy(Bucket=bucket)["Policy"])
        except Exception:
            policy = {"Version": "2012-10-17", "Statement": []}
        # Remove any existing DenyNonTLS to avoid duplicates (idempotent)
        policy["Statement"] = [
            s for s in policy["Statement"] if s.get("Sid") != "DenyNonTLS"
        ]
        stmt = dict(self._DENY_STMT)
        stmt["Resource"] = [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]
        policy["Statement"].append(stmt)
        return json.dumps(policy)

    def apply(self):
        self._s3().put_bucket_policy(
            Bucket=self.resource_id, Policy=self._merged_policy()
        )

    def verify(self):
        try:
            pol = json.loads(
                self._s3().get_bucket_policy(Bucket=self.resource_id)["Policy"]
            )
            return any(s.get("Sid") == "DenyNonTLS" for s in pol.get("Statement", []))
        except Exception:
            return False

    def rollback(self, snapshot: dict[str, Any]):
        original = snapshot.get("Policy")
        if original:
            self._s3().put_bucket_policy(Bucket=self.resource_id, Policy=original)
        else:
            try:
                self._s3().delete_bucket_policy(Bucket=self.resource_id)
            except Exception:
                pass

    def to_terraform(self):
        return (
            f"# Merge into the aws_s3_bucket_policy for {self.resource_id}\n"
            "# Statement: DenyNonTLS\n"
            "# Effect: Deny | Action: s3:* | Condition: aws:SecureTransport = false"
        )

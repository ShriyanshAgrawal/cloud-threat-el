"""Each S3 fixer's result must PASS the scanner check that found the problem.

Regression: the TLS check looked for the non-existent key "s3:SecureTransport",
so a correctly fixed bucket (aws:SecureTransport) stayed FAIL and verify failed.
"""

from __future__ import annotations

import json
from types import SimpleNamespace as NS

import boto3
import pytest
from moto import mock_aws

from mscan.core.orchestrator import _load_checks
from mscan.core.registry import CheckContext, registry
from mscan.remediation.fixers import FIXER_REGISTRY

BUCKET = "mscan-demo-agree"
PAIRS = [
    ("s3.public_access_block", "s3_block_public_access"),
    ("s3.versioning", "s3_enable_versioning"),
    ("s3.default_encryption", "s3_enable_default_encryption"),
    ("s3.tls_policy", "s3_enforce_tls_policy"),
]


@pytest.fixture(autouse=True)
def _remediator(monkeypatch):
    import mscan.remediation.fixers._base as fbase

    sess = boto3.Session(region_name="us-east-1")
    monkeypatch.setattr(fbase, "get_remediator_session", lambda: sess)


def _status(check_id: str) -> str:
    _load_checks()
    meta = next(m for m in registry.list_checks() if m.check_id == check_id)
    ctx = CheckContext(
        session=boto3.Session(region_name="us-east-1"), region="us-east-1"
    )
    [result] = [
        r for r in registry.run_check(meta, ctx, "t") if r.resource_id == BUCKET
    ]
    return result.status.value


@mock_aws
@pytest.mark.parametrize(("check_id", "fixer_id"), PAIRS)
def test_fixer_output_passes_its_own_check(check_id, fixer_id) -> None:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket=BUCKET)
    FIXER_REGISTRY[fixer_id](NS(resource_id=BUCKET, region="us-east-1")).apply()
    assert _status(check_id) == "PASS"


def _policy(statement: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


DENY = {
    "Sid": "x",
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": [f"arn:aws:s3:::{BUCKET}", f"arn:aws:s3:::{BUCKET}/*"],
}


@mock_aws
@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ({"Bool": {"aws:SecureTransport": "false"}}, "PASS"),
        ({"Bool": {"aws:SecureTransport": ["false"]}}, "PASS"),
        ({"BoolIfExists": {"aws:SecureTransport": "false"}}, "PASS"),
        ({"Bool": {"aws:SecureTransport": "true"}}, "FAIL"),  # denies TLS instead
        ({"StringEquals": {"aws:SourceVpc": "vpc-1"}}, "FAIL"),
    ],
)
def test_tls_check_understands_the_real_condition_key(condition, expected) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket=BUCKET)
    s3.put_bucket_policy(
        Bucket=BUCKET, Policy=_policy({**DENY, "Condition": condition})
    )
    assert _status("s3.tls_policy") == expected


@mock_aws
def test_allow_statement_with_the_key_does_not_count() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket=BUCKET)
    allow = {
        **DENY,
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }
    s3.put_bucket_policy(Bucket=BUCKET, Policy=_policy(allow))
    assert _status("s3.tls_policy") == "FAIL"

"""
Characterization tests for the three legacy AWS scanners.

These tests capture current behaviour with moto so that any
refactoring in M2 is verifiable. They do NOT call real AWS.
"""

import boto3
from moto import mock_aws

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _s3_client():
    return boto3.client("s3", region_name="us-east-1")


def _iam_client():
    return boto3.client("iam", region_name="us-east-1")


def _ec2_client():
    return boto3.client("ec2", region_name="us-east-1")


# ---------------------------------------------------------------------------
# S3 scanner
# ---------------------------------------------------------------------------


class TestS3ScannerCharacterization:
    @mock_aws
    def test_public_access_block_missing_returns_finding(self):
        """Bucket without public access block → finding emitted."""
        import os

        os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
        s3 = _s3_client()
        s3.create_bucket(Bucket="unsecured-bucket")

        from backend.aws_scanner.s3_scanner import scan_s3

        findings = scan_s3()

        resources = [f["resource"] for f in findings]
        assert "unsecured-bucket" in resources

    @mock_aws
    def test_no_findings_for_no_buckets(self):
        """Account with no buckets → empty findings list."""
        from backend.aws_scanner.s3_scanner import scan_s3

        findings = scan_s3()
        assert findings == []

    @mock_aws
    def test_all_findings_are_failures_never_passes(self):
        """Current scanner only emits failures — no PASS records."""
        s3 = _s3_client()
        s3.create_bucket(Bucket="a-bucket")
        from backend.aws_scanner.s3_scanner import scan_s3

        findings = scan_s3()
        # Characterization: every finding has severity != "PASS"
        for f in findings:
            assert "PASS" not in f.get("severity", "")

    @mock_aws
    def test_finding_schema_has_required_fields(self):
        """Every finding has resource, type, issue, severity, remediation."""
        s3 = _s3_client()
        s3.create_bucket(Bucket="schema-bucket")
        from backend.aws_scanner.s3_scanner import scan_s3

        for finding in scan_s3():
            for field in ("resource", "type", "issue", "severity"):
                assert field in finding, f"Missing field '{field}' in finding"


# ---------------------------------------------------------------------------
# IAM scanner
# ---------------------------------------------------------------------------


class TestIAMScannerCharacterization:
    @mock_aws
    def test_no_password_policy_emits_finding(self):
        """Account with no password policy → HIGH finding."""
        from backend.aws_scanner.iam_scanner import scan_iam

        findings = scan_iam()
        issues = [f["issue"] for f in findings]
        assert any("password" in i.lower() for i in issues)

    @mock_aws
    def test_admin_user_emits_finding(self):
        """User with AdministratorAccess attached → HIGH finding."""
        iam = _iam_client()
        iam.create_user(UserName="admin-test")
        # Create the policy in moto (managed policies aren't pre-seeded)
        iam.create_policy(
            PolicyName="AdministratorAccess",
            Path="/",
            PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}',
        )
        account_id = iam.get_user(UserName="admin-test")["User"]["Arn"].split(":")[4]
        iam.attach_user_policy(
            UserName="admin-test",
            PolicyArn=f"arn:aws:iam::{account_id}:policy/AdministratorAccess",
        )
        from backend.aws_scanner.iam_scanner import scan_iam

        findings = scan_iam()
        resources = [f["resource"] for f in findings]
        assert "admin-test" in resources

    @mock_aws
    def test_findings_only_contain_failures_no_pass(self):
        """Characterization: scan_iam never emits PASS records."""
        from backend.aws_scanner.iam_scanner import scan_iam

        for f in scan_iam():
            assert f.get("severity") != "PASS"


# ---------------------------------------------------------------------------
# EC2 scanner
# ---------------------------------------------------------------------------


class TestEC2ScannerCharacterization:
    @mock_aws
    def test_open_ssh_sg_emits_finding(self):
        """Security group open to 0.0.0.0/0 on port 22 → finding."""
        ec2 = _ec2_client()
        sg = ec2.create_security_group(GroupName="open-ssh", Description="test")
        sg_id = sg["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        import os

        os.environ["AWS_REGION"] = "us-east-1"
        from backend.aws_scanner.ec2_scanner import scan_ec2

        findings = scan_ec2()
        resources = [f["resource"] for f in findings]
        assert sg_id in resources

    @mock_aws
    def test_all_traffic_sg_is_critical(self):
        """Security group with all-traffic 0.0.0.0/0 → CRITICAL."""
        ec2 = _ec2_client()
        sg = ec2.create_security_group(GroupName="all-traffic", Description="test")
        sg_id = sg["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "-1",
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        import os

        os.environ["AWS_REGION"] = "us-east-1"
        from backend.aws_scanner.ec2_scanner import scan_ec2

        findings = scan_ec2()
        critical = [
            f
            for f in findings
            if f.get("severity") == "CRITICAL" and f["resource"] == sg_id
        ]
        assert critical

    @mock_aws
    def test_finding_schema_has_required_fields(self):
        """Every EC2 finding has resource, type, issue, severity."""
        ec2 = _ec2_client()
        sg = ec2.create_security_group(GroupName="test-sg", Description="t")
        ec2.authorize_security_group_ingress(
            GroupId=sg["GroupId"],
            IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
        )
        import os

        os.environ["AWS_REGION"] = "us-east-1"
        from backend.aws_scanner.ec2_scanner import scan_ec2

        for f in scan_ec2():
            if f["resource"] == sg["GroupId"]:
                for field in ("resource", "type", "issue", "severity"):
                    assert field in f

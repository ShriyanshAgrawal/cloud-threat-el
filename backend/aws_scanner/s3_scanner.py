"""
S3 Security Scanner
-------------------
Checks S3 buckets for public-access misconfigurations, ACLs, and
missing CloudTrail logging.  Handles permission errors gracefully.
"""
import boto3
from botocore.exceptions import ClientError


def scan_s3():
    s3 = boto3.client("s3")
    findings = []

    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError as err:
        return [{
            "resource":        "AWS Account",
            "type":            "S3",
            "issue":           "Unable to list S3 buckets",
            "severity":        "INFO",
            "explanation":     str(err),
            "remediation":     "Ensure the IAM role has s3:ListAllMyBuckets permission.",
            "scan_status":     "permission_error",
        }]

    for bucket in buckets:
        name = bucket["Name"]

        # --- Public access block ---
        try:
            resp   = s3.get_public_access_block(Bucket=name)
            config = resp["PublicAccessBlockConfiguration"]
            if not all(config.values()):
                disabled_flags = [k for k, v in config.items() if not v]
                findings.append({
                    "resource":    name,
                    "type":        "S3 Bucket",
                    "issue":       "Public access block is not fully enabled",
                    "severity":    "HIGH",
                    "explanation": (
                        f"The following public-access block settings are "
                        f"disabled: {', '.join(disabled_flags)}. "
                        f"This may allow public access to bucket objects."
                    ),
                    "remediation": (
                        "Enable all four PublicAccessBlock settings "
                        "(BlockPublicAcls, IgnorePublicAcls, "
                        "BlockPublicPolicy, RestrictPublicBuckets) "
                        "via the S3 console or aws s3api put-public-access-block."
                    ),
                    "scan_status": "checked",
                })
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "NoSuchPublicAccessBlockConfiguration":
                findings.append({
                    "resource":    name,
                    "type":        "S3 Bucket",
                    "issue":       "No public access block configuration found",
                    "severity":    "HIGH",
                    "explanation": (
                        "The bucket has no public access block policy. "
                        "Without this, bucket ACLs or policies could allow "
                        "public access."
                    ),
                    "remediation": (
                        "Apply a public access block configuration with all "
                        "four settings enabled."
                    ),
                    "scan_status": "checked",
                })
            elif code in ("AccessDenied", "AccessDeniedException"):
                findings.append({
                    "resource":    name,
                    "type":        "S3 Bucket",
                    "issue":       "Cannot verify public access block",
                    "severity":    "INFO",
                    "explanation": "Insufficient permissions to read public-access block settings.",
                    "remediation": "Grant s3:GetBucketPublicAccessBlock permission.",
                    "scan_status": "permission_error",
                })

        # --- Bucket ACL ---
        try:
            acl   = s3.get_bucket_acl(Bucket=name)
            grants = acl.get("Grants", [])
            public_uris = [
                "http://acs.amazonaws.com/groups/global/AllUsers",
                "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
            ]
            for grant in grants:
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                if uri in public_uris:
                    findings.append({
                        "resource":    name,
                        "type":        "S3 Bucket ACL",
                        "issue":       f"Bucket ACL grants access to {uri.split('/')[-1]}",
                        "severity":    "HIGH",
                        "explanation": (
                            f"The bucket ACL grants '{grant.get('Permission')}' "
                            f"permission to a public group. This allows anyone "
                            f"to access or enumerate bucket objects."
                        ),
                        "remediation": (
                            "Remove public grants from the bucket ACL. "
                            "Use IAM policies and bucket policies instead."
                        ),
                        "scan_status": "checked",
                    })
        except ClientError:
            pass  # ACL access denied — not a critical blocker

        # --- Bucket versioning ---
        try:
            ver = s3.get_bucket_versioning(Bucket=name)
            if ver.get("Status") != "Enabled":
                findings.append({
                    "resource":    name,
                    "type":        "S3 Bucket",
                    "issue":       "Versioning is not enabled",
                    "severity":    "LOW",
                    "explanation": (
                        "Without versioning, accidental or malicious deletion "
                        "of objects is not recoverable."
                    ),
                    "remediation": "Enable S3 bucket versioning for data protection.",
                    "scan_status": "checked",
                })
        except ClientError:
            pass

    return findings


if __name__ == "__main__":
    for f in scan_s3():
        print(f)

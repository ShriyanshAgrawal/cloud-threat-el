"""Fixer registry — maps fixer_id strings to fixer classes."""
from mscan.remediation.fixers.s3_fixers import (
    S3BlockPublicAccess, S3EnableVersioning,
    S3EnableDefaultEncryption, S3EnforceTLSPolicy,
)
from mscan.remediation.fixers.cloudtrail_fixers import (
    CloudTrailStartLogging, CloudTrailEnableLogValidation,
)
from mscan.remediation.fixers.iam_fixers import IAMPasswordPolicyUpdate
from mscan.remediation.fixers.rds_fixers import RDSEnableBackupRetention, RDSDisablePublicAccess
from mscan.remediation.fixers.ec2_fixers import SGRevokeOpenAdminPorts, EBSEnableDefaultEncryption

FIXER_REGISTRY = {
    "s3_block_public_access":           S3BlockPublicAccess,
    "s3_enable_versioning":             S3EnableVersioning,
    "s3_enable_default_encryption":     S3EnableDefaultEncryption,
    "s3_enforce_tls_policy":            S3EnforceTLSPolicy,
    "cloudtrail_start_logging":         CloudTrailStartLogging,
    "cloudtrail_enable_log_validation": CloudTrailEnableLogValidation,
    "iam_password_policy_update":       IAMPasswordPolicyUpdate,
    "rds_enable_backup_retention":      RDSEnableBackupRetention,
    "rds_disable_public_access":        RDSDisablePublicAccess,
    "sg_revoke_open_admin_ports":       SGRevokeOpenAdminPorts,
    "ebs_enable_default_encryption":    EBSEnableDefaultEncryption,
}

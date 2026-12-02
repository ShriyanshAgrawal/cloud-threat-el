"""
MITRE ATT&CK Mapper
-------------------
Maps AWS CloudTrail events to MITRE ATT&CK techniques.

Mappings indicate potential associations based on observed event type
and do NOT independently confirm malicious intent or confirmed attacks.

References: https://attack.mitre.org/
"""

MITRE_MAPPING = {
    # --- Initial Access ---
    "ConsoleLogin": {
        "technique":   "T1078",
        "sub":         None,
        "name":        "Valid Accounts",
        "tactic":      "Initial Access",
        "explanation": (
            "Console login events may represent legitimate access or the use "
            "of valid, stolen, or brute-forced credentials to gain initial access."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1078/",
    },

    # --- Persistence ---
    "CreateAccessKey": {
        "technique":   "T1098",
        "sub":         "T1098.001",
        "name":        "Account Manipulation: Additional Cloud Credentials",
        "tactic":      "Persistence",
        "explanation": (
            "Creating an IAM access key establishes programmatic credentials "
            "that persist beyond a session and can be used to maintain access."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1098/001/",
    },
    "CreateLoginProfile": {
        "technique":   "T1098",
        "sub":         "T1098.001",
        "name":        "Account Manipulation: Additional Cloud Credentials",
        "tactic":      "Persistence",
        "explanation": (
            "Creating a login profile for an IAM user enables console access "
            "that may not have existed before, potentially establishing persistence."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1098/001/",
    },
    "UpdateLoginProfile": {
        "technique":   "T1098",
        "sub":         "T1098.001",
        "name":        "Account Manipulation: Additional Cloud Credentials",
        "tactic":      "Persistence",
        "explanation": "Updating a login profile changes console credentials.",
        "reference":   "https://attack.mitre.org/techniques/T1098/001/",
    },

    # --- Privilege Escalation ---
    "AttachUserPolicy": {
        "technique":   "T1078",
        "sub":         "T1078.004",
        "name":        "Valid Accounts: Cloud Accounts",
        "tactic":      "Privilege Escalation",
        "explanation": (
            "Attaching a managed IAM policy to a user can grant elevated "
            "permissions, potentially escalating privileges beyond what was "
            "originally intended."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1078/004/",
    },
    "PutUserPolicy": {
        "technique":   "T1078",
        "sub":         "T1078.004",
        "name":        "Valid Accounts: Cloud Accounts",
        "tactic":      "Privilege Escalation",
        "explanation": (
            "Modifying or creating an inline IAM user policy can grant "
            "unrestricted permissions, enabling privilege escalation."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1078/004/",
    },
    "AttachRolePolicy": {
        "technique":   "T1078",
        "sub":         "T1078.004",
        "name":        "Valid Accounts: Cloud Accounts",
        "tactic":      "Privilege Escalation",
        "explanation": "Attaching a policy to an IAM role may elevate effective permissions.",
        "reference":   "https://attack.mitre.org/techniques/T1078/004/",
    },
    "PutRolePolicy": {
        "technique":   "T1078",
        "sub":         "T1078.004",
        "name":        "Valid Accounts: Cloud Accounts",
        "tactic":      "Privilege Escalation",
        "explanation": "An inline role policy modification can expand role permissions.",
        "reference":   "https://attack.mitre.org/techniques/T1078/004/",
    },
    "CreatePolicyVersion": {
        "technique":   "T1078",
        "sub":         "T1078.004",
        "name":        "Valid Accounts: Cloud Accounts",
        "tactic":      "Privilege Escalation",
        "explanation": (
            "Creating a new IAM policy version with broader permissions is a "
            "known privilege escalation path in AWS."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1078/004/",
    },
    "AddUserToGroup": {
        "technique":   "T1078",
        "sub":         "T1078.004",
        "name":        "Valid Accounts: Cloud Accounts",
        "tactic":      "Privilege Escalation",
        "explanation": (
            "Adding a user to an IAM group may grant that user the group's "
            "permissions, potentially escalating privileges."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1078/004/",
    },

    # --- Defense Evasion ---
    "StopLogging": {
        "technique":   "T1562",
        "sub":         "T1562.008",
        "name":        "Impair Defenses: Disable Cloud Logs",
        "tactic":      "Defense Evasion",
        "explanation": (
            "Stopping a CloudTrail trail prevents AWS API events from being "
            "logged, which removes the audit trail for subsequent actions."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1562/008/",
    },
    "DeleteTrail": {
        "technique":   "T1562",
        "sub":         "T1562.008",
        "name":        "Impair Defenses: Disable Cloud Logs",
        "tactic":      "Defense Evasion",
        "explanation": (
            "Deleting a CloudTrail trail permanently removes the logging "
            "configuration and destroys evidence of prior and future activity."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1562/008/",
    },
    "UpdateTrail": {
        "technique":   "T1562",
        "sub":         "T1562.008",
        "name":        "Impair Defenses: Disable Cloud Logs",
        "tactic":      "Defense Evasion",
        "explanation": (
            "Modifying a CloudTrail trail's configuration can limit which "
            "events are logged or redirect logs to an attacker-controlled bucket."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1562/008/",
    },
    "PutEventSelectors": {
        "technique":   "T1562",
        "sub":         "T1562.008",
        "name":        "Impair Defenses: Disable Cloud Logs",
        "tactic":      "Defense Evasion",
        "explanation": (
            "Modifying event selectors can exclude specific API calls from "
            "being logged, creating blind spots in the audit trail."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1562/008/",
    },
    "AuthorizeSecurityGroupIngress": {
        "technique":   "T1562",
        "sub":         "T1562.007",
        "name":        "Impair Defenses: Disable or Modify Cloud Firewall",
        "tactic":      "Defense Evasion",
        "explanation": (
            "Adding overly permissive inbound rules to a security group "
            "weakens network-level defenses and may expose services to the internet."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1562/007/",
    },
    "DeactivateMFADevice": {
        "technique":   "T1562",
        "sub":         "T1562.001",
        "name":        "Impair Defenses: Disable or Modify Tools",
        "tactic":      "Defense Evasion",
        "explanation": (
            "Deactivating an MFA device removes an authentication control "
            "and may allow account access with only a password."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1562/001/",
    },

    # --- Discovery ---
    "DescribeInstances": {
        "technique":   "T1580",
        "sub":         None,
        "name":        "Cloud Infrastructure Discovery",
        "tactic":      "Discovery",
        "explanation": (
            "Enumerating EC2 instances reveals the cloud environment's "
            "structure and may help an attacker identify targets."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1580/",
    },
    "DescribeRegions": {
        "technique":   "T1580",
        "sub":         None,
        "name":        "Cloud Infrastructure Discovery",
        "tactic":      "Discovery",
        "explanation": "Discovering available AWS regions is a reconnaissance step.",
        "reference":   "https://attack.mitre.org/techniques/T1580/",
    },
    "DescribeVpcs": {
        "technique":   "T1580",
        "sub":         None,
        "name":        "Cloud Infrastructure Discovery",
        "tactic":      "Discovery",
        "explanation": "Enumerating VPCs reveals the network layout of the AWS account.",
        "reference":   "https://attack.mitre.org/techniques/T1580/",
    },
    "DescribeSecurityGroups": {
        "technique":   "T1580",
        "sub":         None,
        "name":        "Cloud Infrastructure Discovery",
        "tactic":      "Discovery",
        "explanation": (
            "Listing security groups reveals firewall rules and can help "
            "identify weaknesses or lateral movement targets."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1580/",
    },
    "DescribeSubnets": {
        "technique":   "T1580",
        "sub":         None,
        "name":        "Cloud Infrastructure Discovery",
        "tactic":      "Discovery",
        "explanation": "Subnet enumeration maps the internal network structure.",
        "reference":   "https://attack.mitre.org/techniques/T1580/",
    },
    "ListBuckets": {
        "technique":   "T1619",
        "sub":         None,
        "name":        "Cloud Storage Object Discovery",
        "tactic":      "Discovery",
        "explanation": (
            "Listing S3 buckets reveals what data stores exist in the account "
            "and may identify sensitive targets."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1619/",
    },
    "ListUsers": {
        "technique":   "T1087",
        "sub":         "T1087.004",
        "name":        "Account Discovery: Cloud Account",
        "tactic":      "Discovery",
        "explanation": (
            "Enumerating IAM users allows an attacker to understand the "
            "account's user base and identify targets for privilege escalation."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1087/004/",
    },
    "ListRoles": {
        "technique":   "T1087",
        "sub":         "T1087.004",
        "name":        "Account Discovery: Cloud Account",
        "tactic":      "Discovery",
        "explanation": "Enumerating IAM roles reveals the trust relationships and permissions.",
        "reference":   "https://attack.mitre.org/techniques/T1087/004/",
    },

    # --- Exfiltration ---
    "GetObject": {
        "technique":   "T1530",
        "sub":         None,
        "name":        "Data from Cloud Storage",
        "tactic":      "Exfiltration",
        "explanation": (
            "Downloading S3 objects could represent data exfiltration, "
            "especially when done by unexpected principals or from unusual IPs."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1530/",
    },

    # --- S3 Policy changes ---
    "PutBucketPolicy": {
        "technique":   "T1562",
        "sub":         "T1562.007",
        "name":        "Impair Defenses: Disable or Modify Cloud Firewall",
        "tactic":      "Defense Evasion",
        "explanation": (
            "Modifying an S3 bucket policy can remove access controls or "
            "grant unintended public or cross-account access."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1562/007/",
    },
    "DeleteBucketPolicy": {
        "technique":   "T1562",
        "sub":         "T1562.007",
        "name":        "Impair Defenses: Disable or Modify Cloud Firewall",
        "tactic":      "Defense Evasion",
        "explanation": (
            "Deleting an S3 bucket policy removes access restrictions, "
            "which may expose bucket contents."
        ),
        "reference":   "https://attack.mitre.org/techniques/T1562/007/",
    },
}


def map_event(event_name: str) -> dict:
    """
    Return the MITRE ATT&CK mapping for a CloudTrail event name.
    Returns an 'Unknown' mapping if no entry exists.
    """
    return MITRE_MAPPING.get(
        event_name,
        {
            "technique":   "Unknown",
            "sub":         None,
            "name":        "Unmapped Event",
            "tactic":      "Unknown",
            "explanation": "No MITRE ATT&CK technique mapping exists for this event.",
            "reference":   "https://attack.mitre.org/",
        }
    )


def map_cloudtrail_events(events: list) -> dict:
    """
    Map a list of CloudTrail events to MITRE techniques.

    Returns a summary dict with:
      - techniques: unique technique IDs observed and event counts
      - mapped_events: full event list with technique annotations
      - unmapped_suspicious_events: suspicious events with no mapping
    """
    mapped_events = []
    unmapped_suspicious = []

    for event in events:
        event_name = event.get("event", "Unknown")
        mapping    = map_event(event_name)

        if mapping["technique"] != "Unknown":
            mapped_events.append({
                **event,
                "mitre_technique_id":   mapping.get("sub") or mapping["technique"],
                "mitre_technique_name": mapping["name"],
                "mitre_tactic":         mapping["tactic"],
                "mitre_explanation":    mapping["explanation"],
                "mitre_reference":      mapping["reference"],
                "mapping_status":       "Mapped",
            })
        elif event.get("is_suspicious"):
            unmapped_suspicious.append(event)

    # Aggregate technique counts
    techniques = {}
    for event in mapped_events:
        tid = event["mitre_technique_id"]
        if tid not in techniques:
            techniques[tid] = {
                "technique_id":   tid,
                "technique_name": event["mitre_technique_name"],
                "tactic":         event["mitre_tactic"],
                "explanation":    event["mitre_explanation"],
                "reference":      event["mitre_reference"],
                "event_count":    0,
                "events":         [],
            }
        techniques[tid]["event_count"] += 1
        # Keep at most 5 sample event names
        if len(techniques[tid]["events"]) < 5:
            techniques[tid]["events"].append(event.get("event"))

    return {
        "total_events":                 len(events),
        "total_mapped_events":          len(mapped_events),
        "total_unmapped_suspicious_events": len(unmapped_suspicious),
        "techniques":                   list(techniques.values()),
        "mapped_events":                mapped_events,
        "unmapped_suspicious_events":   unmapped_suspicious,
    }

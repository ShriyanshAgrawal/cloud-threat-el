
import ipaddress
from backend.database.db import get_all_iocs


def normalize_ip(value):
    """
    Normalize valid IPv4 and IPv6 addresses.
    Return None if the value is not a valid IP address.
    """
    if not value:
        return None

    value = str(value).strip()

    # Handle IPv6 addresses enclosed in square brackets.
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def correlate_threats(events, iocs=None):

    if iocs is None:
        iocs = get_all_iocs()

    # Build a dictionary of normalized IP indicators.
    malicious_ips = {}

    for item in iocs:

        indicator_type = str(
            item.get("indicator_type", "")
        ).strip().lower()

        if indicator_type not in ["ipv4", "ipv6"]:
            continue

        indicator = normalize_ip(item.get("indicator"))

        if indicator:
            malicious_ips[indicator] = item

    alerts = []

    # Compare CloudTrail source IPs against stored IP indicators.
    for event in events:

        source_ip = normalize_ip(event.get("source_ip"))

        if not source_ip:
            continue

        if source_ip in malicious_ips:

            matched_ioc = malicious_ips[source_ip]

            alerts.append({

                "event": event.get("event"),

                "username": event.get("username"),

                "source_ip": source_ip,

                "event_time": event.get("event_time"),

                "event_source": event.get("event_source"),

                "severity": matched_ioc.get("severity") or "HIGH",

                "description":
                    "CloudTrail source IP matched a stored threat IOC",

                "matched_indicator": matched_ioc.get("indicator"),

                "matched_source": matched_ioc.get("source"),

                "indicator_type": matched_ioc.get("indicator_type"),

                "confidence": matched_ioc.get("confidence"),

                "first_seen": matched_ioc.get("first_seen"),

                "last_seen": matched_ioc.get("last_seen")

            })

    return alerts

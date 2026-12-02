"""
OTX Threat Intelligence Collector
----------------------------------
Collects IOC indicators from AlienVault OTX subscribed pulses.

Indicators are tagged with:
  - type (IPv4, domain, URL, FileHash-SHA256, hostname, CVE, etc.)
  - source pulse name
  - severity derived from adversary / TLP / tags
  - confidence (OTX does not publish confidence scores; we use a
    sensible default of 70 for subscribed-feed indicators)

No threat intelligence data is fabricated.
"""
import os
import requests

from dotenv import load_dotenv
from backend.database.db import save_iocs

load_dotenv()

OTX_API_KEY = os.getenv("OTX_API_KEY")
OTX_BASE    = "https://otx.alienvault.com/api/v1"


def _derive_severity(pulse: dict) -> str:
    """
    Map OTX pulse metadata to a severity level.
    OTX does not expose a numeric severity; we infer it from TLP and tags.
    """
    tags = [str(t).lower() for t in pulse.get("tags", [])]
    name = pulse.get("name", "").lower()

    if any(w in tags or w in name for w in ("critical", "ransomware", "apt", "exploit")):
        return "CRITICAL"
    if any(w in tags or w in name for w in ("high", "malware", "phish", "c2", "command")):
        return "HIGH"
    if any(w in tags or w in name for w in ("medium", "suspicious", "scan")):
        return "MEDIUM"
    return "LOW"


def collect_otx_iocs(max_pages: int = 5) -> list:
    """
    Retrieve indicators from OTX subscribed pulses.

    Parameters
    ----------
    max_pages : int
        Limit on API pages to fetch (each page ~ 10 pulses).
        Keeps runtime predictable during demos.

    Returns
    -------
    list of indicator dicts ready for save_iocs()
    """
    if not OTX_API_KEY:
        raise ValueError(
            "OTX_API_KEY is not set. "
            "Add it to your .env file to collect threat intelligence."
        )

    headers     = {"X-OTX-API-KEY": OTX_API_KEY}
    url         = f"{OTX_BASE}/pulses/subscribed"
    indicators  = []
    page        = 1

    while url and page <= max_pages:
        try:
            resp = requests.get(url, headers=headers, timeout=30)
            resp.raise_for_status()
            data = resp.json()
        except requests.exceptions.Timeout:
            print(f"OTX request timed out on page {page}.")
            break
        except requests.exceptions.HTTPError as err:
            print(f"OTX HTTP error on page {page}: {err}")
            break
        except Exception as err:
            print(f"OTX error on page {page}: {err}")
            break

        pulses = data.get("results", [])
        if not pulses:
            break

        for pulse in pulses:
            severity   = _derive_severity(pulse)
            pulse_name = pulse.get("name", "AlienVault OTX")

            for ind in pulse.get("indicators", []):
                value = ind.get("indicator", "").strip()
                if not value:
                    continue

                indicators.append({
                    "indicator":      value,
                    "type":           ind.get("type", "UNKNOWN"),
                    "source":         f"OTX: {pulse_name}"[:100],
                    "severity":       severity,
                    "confidence":     70,  # OTX subscribed feed default
                })

        url = data.get("next")  # OTX pagination
        page += 1

    return indicators


if __name__ == "__main__":
    results = collect_otx_iocs()
    print(f"Total IOCs collected: {len(results)}")

    saved = save_iocs(results)
    print(f"New records saved:    {saved}")

    for item in results[:5]:
        print(item)

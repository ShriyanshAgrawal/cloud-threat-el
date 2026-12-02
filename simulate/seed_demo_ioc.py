"""
Demo IOC Seeder
---------------
Inserts your current public IP into the iocs table so the correlation
engine immediately finds matches against your own CloudTrail events.

This is for demonstration purposes only.  Run once before showing the
correlation feature.  The inserted record is labelled source='Demo'
so it is easy to identify and delete afterwards.

Usage:
  python simulate/seed_demo_ioc.py           -- inserts your IP
  python simulate/seed_demo_ioc.py --cleanup -- removes the demo IOC
"""
import argparse
import sys
import requests
from dotenv import load_dotenv

load_dotenv()

from backend.database.db import engine
from sqlalchemy import text
from datetime import datetime


def get_public_ip() -> str:
    """Return your current public IPv4 address."""
    for url in [
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
    ]:
        try:
            r = requests.get(url, timeout=5)
            ip = r.text.strip()
            if ip:
                return ip
        except Exception:
            continue
    raise RuntimeError("Could not determine public IP address.")


def seed(ip: str) -> None:
    now = datetime.utcnow()
    with engine.begin() as conn:
        result = conn.execute(
            text("""
                INSERT IGNORE INTO iocs
                    (indicator, indicator_type, source,
                     severity, confidence, first_seen, last_seen)
                VALUES
                    (:ip, 'IPv4', 'Demo',
                     'HIGH', 85, :now, :now)
            """),
            {"ip": ip, "now": now},
        )
    if result.rowcount:
        print(f"[OK] Inserted {ip} as Demo IOC (HIGH, confidence=85)")
    else:
        print(f"[OK] {ip} already in IOC table — no change needed")


def cleanup(ip: str) -> None:
    with engine.begin() as conn:
        result = conn.execute(
            text("DELETE FROM iocs WHERE indicator = :ip AND source = 'Demo'"),
            {"ip": ip},
        )
    if result.rowcount:
        print(f"[OK] Removed Demo IOC for {ip}")
    else:
        print(f"[--] No Demo IOC found for {ip}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--cleanup", action="store_true",
        help="Remove the demo IOC instead of inserting it.",
    )
    args = parser.parse_args()

    print("Detecting public IP...", end=" ", flush=True)
    try:
        ip = get_public_ip()
    except RuntimeError as e:
        print(f"\n[FAIL] {e}")
        sys.exit(1)
    print(ip)

    if args.cleanup:
        cleanup(ip)
    else:
        seed(ip)
        print()
        print("Next steps:")
        print("  1. Open the Threat Intelligence page")
        print("  2. Click 'Run Correlation'")
        print(f"  3. All {ip} CloudTrail events will now match")
        print()
        print("To remove afterwards:")
        print("  python simulate/seed_demo_ioc.py --cleanup")


if __name__ == "__main__":
    main()

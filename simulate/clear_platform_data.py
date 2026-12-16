"""
Clear Platform Data
-------------------
Resets all incident, source-reputation, and simulation IOC data in the
MySQL database so the platform starts from a clean state.

The iocs table (OTX indicators) is preserved by default.
Pass --all to also wipe IOCs.

Usage (from project root):
  python -m simulate.clear_platform_data              # clear incidents + sim IOCs
  python -m simulate.clear_platform_data --all        # clear everything including OTX IOCs
  python -m simulate.clear_platform_data --incidents  # incidents only
"""
import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

from backend.database.db import engine
from sqlalchemy import text


def confirm(prompt: str) -> bool:
    answer = input(f"  {prompt} [y/N] ").strip().lower()
    return answer == "y"


def clear(args) -> None:
    with engine.begin() as conn:

        if args.all or args.incidents or (not args.all and not args.incidents):
            # incident_history has FK to incidents — delete it first
            h = conn.execute(text("DELETE FROM incident_history")).rowcount
            i = conn.execute(text("DELETE FROM incidents")).rowcount
            conn.execute(text("ALTER TABLE incidents AUTO_INCREMENT = 1"))
            conn.execute(text("ALTER TABLE incident_history AUTO_INCREMENT = 1"))
            print(f"  [OK] Deleted {i} incident(s) and {h} history row(s)")

        # Always remove simulation IOCs (Honeytoken, Demo, Sim-KillChain sources)
        sim_ioc = conn.execute(
            text("DELETE FROM iocs WHERE source IN ('Honeytoken','Demo','Sim-KillChain')")
        ).rowcount
        if sim_ioc:
            print(f"  [OK] Removed {sim_ioc} simulation IOC(s) (Honeytoken/Demo sources)")

        # Also remove your current public IP from the IOC table regardless of source,
        # since the honeytoken mechanism always inserts it and it may have been
        # re-inserted between cleanup attempts.
        try:
            import requests
            my_ip = requests.get("https://api.ipify.org", timeout=5).text.strip()
            if my_ip:
                removed_ip = conn.execute(
                    text("DELETE FROM iocs WHERE indicator = :ip"),
                    {"ip": my_ip}
                ).rowcount
                if removed_ip:
                    print(f"  [OK] Removed {removed_ip} IOC(s) for your public IP ({my_ip})")
        except Exception:
            pass  # offline or rate-limited — not critical

        # Remove simulation honeytokens
        ht = conn.execute(
            text("DELETE FROM honeytokens WHERE label LIKE '%sim-killchain%' OR label LIKE '%[sim%'")
        ).rowcount
        if ht:
            print(f"  [OK] Removed {ht} simulation honeytoken(s)")

        # Reset source reputation
        sr = conn.execute(text("DELETE FROM source_reputation")).rowcount
        if sr:
            print(f"  [OK] Reset {sr} source reputation row(s)")

        if args.all:
            ioc = conn.execute(text("DELETE FROM iocs")).rowcount
            conn.execute(text("ALTER TABLE iocs AUTO_INCREMENT = 1"))
            print(f"  [OK] Deleted all {ioc} IOC(s) including OTX indicators")
        else:
            remaining = conn.execute(text("SELECT COUNT(*) FROM iocs")).scalar()
            print(f"  [--] OTX IOCs preserved ({remaining} indicators kept)")

    print("\n  Platform data cleared. Ready for a fresh demo run.")


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Reset platform database for a clean demo state."
    )
    ap.add_argument("--all", action="store_true",
                    help="Also wipe OTX IOC indicators (full reset).")
    ap.add_argument("--incidents", action="store_true",
                    help="Clear incidents only.")
    ap.add_argument("--yes", "-y", action="store_true",
                    help="Skip confirmation prompt.")
    args = ap.parse_args()

    print()
    if args.all:
        scope = "ALL data (incidents, IOCs, honeytokens, source reputation)"
    elif args.incidents:
        scope = "incidents and incident history only"
    else:
        scope = "incidents, simulation IOCs, honeytokens, source reputation"

    print(f"  This will delete: {scope}")
    print(f"  AWS CloudTrail events are NOT affected — they live in AWS, not here.")
    print()

    if not args.yes and not confirm("Proceed?"):
        print("  Aborted.")
        return

    clear(args)


if __name__ == "__main__":
    main()

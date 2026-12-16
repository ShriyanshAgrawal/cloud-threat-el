"""
Operation Stolen Key  -  narrated AWS kill-chain simulation
===========================================================
A seven-phase attack against YOUR OWN AWS account that produces real
CloudTrail events for the platform to detect.  Unlike simulate_attack.py
(5 independent calls), this tells a story:

  0  Setup         defender plants honeytokens (decoy IAM user + decoy bucket)
  1  Recon         enumerate the account                      T1580 T1619 T1087.004
  2  Initial access  a "leaked" decoy key is tried (all DENIED)  honeytoken -> CRITICAL
  3  Persistence   backdoor user, console password, access key  T1136.003 T1098.001
  4  Priv-esc      CreatePolicyVersion -> "*:*" as default      T1078.004
  5  Defence evasion  open SSH/RDP to the world; blind CloudTrail  T1562.007 T1562.008
  6  Collection    stage data in S3, share it externally        T1530 T1562.007

Everything except phase 2 runs under YOUR credentials, standing in for a
hijacked admin session.  Phase 2 uses the decoy user's own key.

Safety
------
* Dry-run by default.  --execute is required for any AWS call.
* Everything created is named "sim-kc-*"; the only trail it ever touches
  is one it created itself (name checked before every stop/delete).
* Resources are removed automatically at the end (even on Ctrl-C or error).
  --cleanup is a stateless sweep by name/prefix, so it works even if a
  previous run crashed.  Use --keep to leave resources for inspection.
* Secrets (backdoor password, backdoor access key secret) are never
  printed or stored.
* No instances, no data of yours, and no existing resources are modified.

CloudTrail delivers events with a 5-15 minute delay.  --wait polls until
they are visible; --sync then calls the platform's POST /incidents/sync.

Usage (from the project root)
-----------------------------
  python simulate/simulate_killchain.py                       # dry-run + expected detections
  python simulate/simulate_killchain.py --execute             # run it for real
  python simulate/simulate_killchain.py --execute --step      # pause between phases (live demo)
  python simulate/simulate_killchain.py --execute --wait --sync
  python simulate/simulate_killchain.py --execute --seed-ioc  # also make your IP a threat-intel hit
  python simulate/simulate_killchain.py --cleanup             # sweep anything left behind

Required IAM permissions (the executing identity): iam:* on sim-kc-*
entities, ec2:{Describe*,CreateSecurityGroup,DeleteSecurityGroup,
AuthorizeSecurityGroupIngress}, s3:* on sim-kc-* buckets, s3:ListAllMyBuckets,
cloudtrail:{CreateTrail,StartLogging,StopLogging,PutEventSelectors,
UpdateTrail,DeleteTrail,DescribeTrails,LookupEvents}, sts:GetCallerIdentity.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import secrets
import string
import sys
import time
import uuid
from datetime import datetime, timezone

# Allow `python simulate/simulate_killchain.py` as well as `-m simulate.simulate_killchain`
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from dotenv import load_dotenv

load_dotenv()

AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")

# ---------------------------------------------------------------------------
# Names.  Everything created carries the sim-kc prefix.
# ---------------------------------------------------------------------------

PREFIX = "sim-kc"
BACKDOOR_USER = f"{PREFIX}-backdoor-svc"
DECOY_USER = f"{PREFIX}-svc-backup-admin"        # honeytoken (iam_username)
GROUP_NAME = f"{PREFIX}-ops-admins"
POLICY_NAME = f"{PREFIX}-escalation-policy"
SG_NAME = f"{PREFIX}-open-sg"
TRAIL_PREFIX = f"{PREFIX}-trail-"
HONEY_LABEL = "[sim-killchain]"
IOC_SOURCE = "Sim-KillChain"
EXTERNAL_ACCOUNT = "111122223333"                 # stand-in for "attacker's account"
TAGS = [{"Key": "Simulation", "Value": "cloud-threat-platform"}]

DENY_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
              "NoSuchBucket", "403", "404", "AllAccessDisabled"}
PROPAGATION_CODES = {"InvalidClientTokenId", "AuthFailure", "InvalidAccessKeyId",
                     "NoSuchEntity", "NoSuchEntityException"}


# ---------------------------------------------------------------------------
# Terminal helpers
# ---------------------------------------------------------------------------

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
if os.name == "nt":
    os.system("")  # enable ANSI escapes in Windows terminals

_COLOR = sys.stdout.isatty() and not os.getenv("NO_COLOR")


def _c(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if _COLOR else s


def red(s): return _c("31", s)
def green(s): return _c("32", s)
def yellow(s): return _c("33", s)
def cyan(s): return _c("36", s)
def bold(s): return _c("1", s)
def dim(s): return _c("2", s)


_MUTE = False


def out(msg: str = "") -> None:
    if not _MUTE:
        print(msg, flush=True)


# ---------------------------------------------------------------------------
# Expected-detection lookup (reads the platform's own rule + MITRE tables so
# the plan can never drift out of sync with the code that will detect it)
# ---------------------------------------------------------------------------

try:
    from backend.detection.aws_detection import DETECTION_RULES
    from backend.mitre.attack_mapper import map_event
except Exception:  # platform code not importable -> plan simply omits the columns
    DETECTION_RULES, map_event = {}, None


def expectation(event: str, honey: bool = False) -> tuple[str, str]:
    """Return (platform severity, MITRE id) the platform should assign to a CloudTrail event."""
    tid = "-"
    if map_event:
        m = map_event(event)
        if m["technique"] != "Unknown":
            tid = m.get("sub") or m["technique"]
    if honey:
        return "CRITICAL*", tid
    rule = DETECTION_RULES.get(event)
    return (rule["severity"] if rule else "-"), tid


# ---------------------------------------------------------------------------
# Small AWS helpers
# ---------------------------------------------------------------------------

def err_code(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code", "ClientError")
    return type(exc).__name__


def retry(fn, codes=PROPAGATION_CODES, tries: int = 8, delay: float = 3.0):
    """Retry an AWS call while IAM changes propagate."""
    for attempt in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if err_code(exc) not in codes or attempt == tries - 1:
                raise
            time.sleep(delay)


def make_password() -> str:
    """Random password meeting typical IAM policies. Never shown or stored."""
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*"]
    chars = [secrets.choice(p) for p in pools]
    chars += [secrets.choice("".join(pools)) for _ in range(20)]
    random.SystemRandom().shuffle(chars)
    return "".join(chars)


def create_bucket(s3, name: str, region: str) -> None:
    if region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name,
                         CreateBucketConfiguration={"LocationConstraint": region})


def get_public_ip() -> str:
    import requests
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        try:
            ip = requests.get(url, timeout=5).text.strip()
            if ip:
                return ip
        except Exception:
            continue
    raise RuntimeError("Could not determine public IP (pass --seed-ioc <ip>).")


# ---------------------------------------------------------------------------
# Optional platform integration (DB)
# ---------------------------------------------------------------------------

def db_register_honeytokens(account: str) -> list[str]:
    from backend.honeytoken.honeytoken import add_honeytoken
    registered = []
    for ttype, value, desc in (
        ("iam_username", DECOY_USER, "Decoy 'backup admin' IAM user"),
        ("bucket_name", f"{PREFIX}-prod-customer-backups-{account}", "Decoy customer-backup bucket"),
    ):
        try:
            add_honeytoken(ttype, value, f"{HONEY_LABEL} {desc}")
            registered.append(value)
        except Exception as exc:
            # Walk the entire exception chain: SQLAlchemy wraps pymysql
            # IntegrityError several levels deep.
            is_dupe = False
            current = exc
            while current is not None:
                msg = str(current)
                if "1062" in msg or "Duplicate entry" in msg or "IntegrityError" in msg:
                    is_dupe = True
                    break
                current = getattr(current, "__cause__", None) or getattr(current, "__context__", None)
            if is_dupe:
                registered.append(value)
                out(f"    {dim('already registered')} honeytoken {value}")
            else:
                out(f"    {yellow('skip')} honeytoken {value}: {str(exc)[:80]}")
    return registered


def db_remove_honeytokens_and_ioc() -> str:
    from sqlalchemy import text
    from backend.database.db import engine
    # The platform auto-promotes the source IP of any honeytoken hit into the IOC table
    # (source 'Honeytoken').  Because this simulation runs from YOUR machine, that IP is yours.
    # seed_demo_ioc.py inserts with source='Demo'.  Remove both.
    try:
        my_ip = get_public_ip()
    except Exception:
        my_ip = None
    with engine.begin() as conn:
        ht = conn.execute(text("DELETE FROM honeytokens WHERE label LIKE :p"),
                          {"p": f"{HONEY_LABEL}%"}).rowcount
        ioc = conn.execute(text("DELETE FROM iocs WHERE source = :s"),
                           {"s": IOC_SOURCE}).rowcount
        if my_ip:
            ioc += conn.execute(
                text("DELETE FROM iocs WHERE source IN ('Honeytoken','Demo') AND indicator = :ip"),
                {"ip": my_ip}).rowcount
    return f"{ht} honeytoken(s), {ioc} IOC(s) removed from the platform DB"


def db_seed_ioc(ip: str) -> bool:
    from sqlalchemy import text
    from backend.database.db import engine
    now = datetime.utcnow()
    with engine.begin() as conn:
        r = conn.execute(text("""
            INSERT IGNORE INTO iocs (indicator, indicator_type, source, severity,
                                     confidence, first_seen, last_seen)
            VALUES (:ip, 'IPv4', :src, 'HIGH', 85, :now, :now)
        """), {"ip": ip, "src": IOC_SOURCE, "now": now})
    return r.rowcount > 0


# ---------------------------------------------------------------------------
# The simulation
# ---------------------------------------------------------------------------

class KillChain:
    def __init__(self, args):
        self.args = args
        self.dry = not args.execute
        self.region = AWS_REGION
        self.run_id = uuid.uuid4().hex[:6]
        self.rows: list[dict] = []
        self.started = datetime.now(timezone.utc)
        self.account = "<your-account-id>"
        self.decoy_key: tuple[str, str] | None = None
        self.trail_name = f"{TRAIL_PREFIX}{self.run_id}"
        self.data_bucket = ""
        self.log_bucket = ""
        self.decoy_bucket = ""
        self.sess = None
        # Clients stay None in dry-run; the lambdas that use them are never invoked.
        self.sts = self.iam = self.ec2 = self.s3 = self.ct = None

    # -- plumbing ------------------------------------------------------------

    def connect(self) -> None:
        self.sess = boto3.Session(profile_name=self.args.profile, region_name=self.region)
        self.sts = self.sess.client("sts")
        self.iam = self.sess.client("iam")
        self.ec2 = self.sess.client("ec2")
        self.s3 = self.sess.client("s3")
        self.ct = self.sess.client("cloudtrail")

    def whoami(self) -> None:
        ident = self.sts.get_caller_identity()
        self.account = ident["Account"]
        out(f"  Account : {bold(self.account)}")
        out(f"  Caller  : {ident['Arn']}")

    def names(self) -> None:
        self.data_bucket = f"{PREFIX}-{self.account}-{self.run_id}-data"
        self.log_bucket = f"{PREFIX}-{self.account}-{self.run_id}-logs"
        self.decoy_bucket = f"{PREFIX}-prod-customer-backups-{self.account}"

    def phase(self, num: int, title: str, tactic: str, story: str, expect: str) -> None:
        if self.args.step and not self.dry and num > 0:
            input(dim("\n  [Enter] to start the next phase... "))
        out(f"\n{cyan('=' * 70)}")
        out(f"  {bold(f'Phase {num}  {title}')}   {dim(tactic)}")
        out(cyan("=" * 70))
        out(f"  {story}")
        out(f"  {dim('Platform should show: ' + expect)}")
        out()

    def act(self, phase: str, label: str, event: str, fn=None, *,
            honey: bool = False, expect_denied: bool = False, detail: str = ""):
        """Run (or plan) one API action and record the outcome."""
        sev, tid = expectation(event, honey)
        row = {"phase": phase, "label": label, "event": event, "sev": sev, "tid": tid}
        result = None
        if self.dry:
            tag, row["status"] = dim("[PLAN]  "), "PLAN"
        else:
            try:
                result = fn()
                tag, row["status"] = green("[OK]    "), "OK"
                if expect_denied:
                    tag, row["status"] = yellow("[OK*]   "), "OK*"
                    detail = detail or "call was permitted (expected a denial)"
            except Exception as exc:  # a failed step must never abort the whole chain
                code = err_code(exc)
                if expect_denied and code in DENY_CODES:
                    tag, row["status"] = yellow("[DENIED]"), "DENIED"
                    detail = f"{code} (expected - honeytoken must still fire)"
                else:
                    tag, row["status"] = red("[FAIL]  "), "FAIL"
                    detail = f"{code}: {str(exc)[:90]}"
        row["detail"] = detail
        self.rows.append(row)
        sev_txt = f"{sev:<9}" if sev != "-" else f"{'':<9}"
        out(f"  {tag} {event:<30} {sev_txt} {tid:<10} {dim(label)}"
            + (f"  {dim('- ' + detail)}" if detail else ""))
        if not self.dry:
            time.sleep(self.args.pace)
        return result

    # -- phases --------------------------------------------------------------

    def phase0_setup(self) -> None:
        self.phase(0, "Setup (defender side)", "preparation",
                   "Plant tripwires: a decoy 'backup admin' IAM user with a key, and a decoy bucket name.",
                   "Honeytokens page lists the decoys")
        p = "0 Setup"
        self.act(p, "create decoy IAM user", "CreateUser",
                 lambda: self.iam.create_user(UserName=DECOY_USER, Tags=TAGS))

        def _key():
            r = self.iam.create_access_key(UserName=DECOY_USER)["AccessKey"]
            self.decoy_key = (r["AccessKeyId"], r["SecretAccessKey"])
        self.act(p, "create decoy access key (the 'leak')", "CreateAccessKey", _key)

        if self.args.no_register:
            out(f"  {dim('(--no-register) register these honeytokens yourself on the Honeytokens page:')}")
            out(f"  {dim('   iam_username = ' + DECOY_USER)}")
            out(f"  {dim('   bucket_name  = ' + self.decoy_bucket)}")
            return
        if self.dry:
            out(f"  {dim('[PLAN]   register honeytokens in the platform DB: ' + DECOY_USER + ', ' + self.decoy_bucket)}")
            return
        try:
            done = db_register_honeytokens(self.account)
            out(f"  {green('[OK]')}     registered {len(done)} honeytoken(s) in the platform DB")
        except Exception as exc:
            out(f"  {yellow('[WARN]')}   could not reach the platform DB ({str(exc)[:70]})")
            out(f"           register manually on the Honeytokens page: iam_username={DECOY_USER}, "
                f"bucket_name={self.decoy_bucket}")

    def phase1_recon(self) -> None:
        self.phase(1, "Reconnaissance", "Discovery  T1580 / T1619 / T1087.004",
                   "With a hijacked session the attacker maps the account: regions, networks, buckets, identities.",
                   "MITRE Analysis (Discovery) + timeline; read-only calls are not flagged as incidents")
        p = "1 Recon"
        e, i = self.ec2, self.iam
        self.act(p, "list regions", "DescribeRegions", lambda: e.describe_regions())
        self.act(p, "list VPCs", "DescribeVpcs", lambda: e.describe_vpcs())
        self.act(p, "list subnets", "DescribeSubnets", lambda: e.describe_subnets())
        self.act(p, "list security groups", "DescribeSecurityGroups", lambda: e.describe_security_groups())
        self.act(p, "list instances", "DescribeInstances", lambda: e.describe_instances())
        self.act(p, "list S3 buckets", "ListBuckets", lambda: self.s3.list_buckets())
        self.act(p, "list IAM users", "ListUsers", lambda: i.list_users())
        self.act(p, "list IAM roles", "ListRoles", lambda: i.list_roles())

    def phase2_initial_access(self) -> None:
        self.phase(2, "Initial access: the leaked decoy key", "Initial Access  T1078 (honeytoken)",
                   "A key 'found in a public repo' is tried. It belongs to the decoy user, so every call\n"
                   "  is denied, and the platform must still treat each one as CRITICAL.",
                   "Honeytoken CRITICAL incidents (risk 100) and the source IP auto-added to the IOC table")
        p = "2 Initial access"
        if self.dry:
            sts = iam = s3 = None
        else:
            if not self.decoy_key:
                out(f"  {red('[SKIP]')}   no decoy key was created in phase 0")
                return
            leaked = boto3.Session(aws_access_key_id=self.decoy_key[0],
                                   aws_secret_access_key=self.decoy_key[1],
                                   region_name=self.region)
            sts, iam, s3 = leaked.client("sts"), leaked.client("iam"), leaked.client("s3")
            out(f"  {dim('Waiting for the new key to propagate...')}")
        self.act(p, "who does this key belong to?", "GetCallerIdentity",
                 lambda: retry(sts.get_caller_identity), honey=True)
        self.act(p, "try to list buckets", "ListBuckets",
                 lambda: s3.list_buckets(), honey=True, expect_denied=True)
        self.act(p, "try to enumerate users", "ListUsers",
                 lambda: iam.list_users(), honey=True, expect_denied=True)
        self.act(p, "probe the decoy bucket", "ListObjects",
                 lambda: s3.list_objects_v2(Bucket=self.decoy_bucket),
                 honey=True, expect_denied=True)
        self.act(p, "try to mint a second key", "CreateAccessKey",
                 lambda: iam.create_access_key(UserName=DECOY_USER),
                 honey=True, expect_denied=True)

    def phase3_persistence(self) -> None:
        self.phase(3, "Persistence: a backdoor identity", "Persistence  T1136.003 / T1098.001",
                   "The attacker creates their own user with a console password and an access key,\n"
                   "  and drops it in a group so they keep access even if the stolen session dies.",
                   "HIGH: CreateLoginProfile, CreateAccessKey;  MEDIUM: AddUserToGroup")
        p = "3 Persistence"
        i = self.iam
        self.act(p, "create backdoor user", "CreateUser",
                 lambda: i.create_user(UserName=BACKDOOR_USER, Tags=TAGS))
        self.act(p, "give it a console password", "CreateLoginProfile",
                 lambda: retry(lambda: i.create_login_profile(
                     UserName=BACKDOOR_USER, Password=make_password(), PasswordResetRequired=True)),
                 detail="password discarded immediately")
        self.act(p, "give it an access key", "CreateAccessKey",
                 lambda: retry(lambda: i.create_access_key(UserName=BACKDOOR_USER)),
                 detail="secret discarded immediately")
        self.act(p, "create an innocuous-looking group", "CreateGroup",
                 lambda: i.create_group(GroupName=GROUP_NAME))
        self.act(p, "add backdoor user to the group", "AddUserToGroup",
                 lambda: retry(lambda: i.add_user_to_group(GroupName=GROUP_NAME, UserName=BACKDOOR_USER)))

    def phase4_privesc(self) -> None:
        self.phase(4, "Privilege escalation: CreatePolicyVersion", "Privilege Escalation  T1078.004",
                   "Classic quiet escalation: attach a harmless-looking policy, then publish a new\n"
                   "  default version that allows *:*.  No AdministratorAccess ever appears.",
                   "HIGH: AttachUserPolicy, CreatePolicyVersion (risk boosted for high-impact events)")
        p = "4 Priv-esc"
        i = self.iam
        benign = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}]}
        god = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        arn = f"arn:aws:iam::{self.account}:policy/{POLICY_NAME}"
        self.act(p, "create a benign customer policy", "CreatePolicy",
                 lambda: i.create_policy(PolicyName=POLICY_NAME, PolicyDocument=json.dumps(benign), Tags=TAGS))
        self.act(p, "attach it to the backdoor user", "AttachUserPolicy",
                 lambda: i.attach_user_policy(UserName=BACKDOOR_USER, PolicyArn=arn))
        self.act(p, "publish *:* as the default version", "CreatePolicyVersion",
                 lambda: i.create_policy_version(PolicyArn=arn, PolicyDocument=json.dumps(god),
                                                 SetAsDefault=True))
        self.act(p, "add an inline policy for redundancy", "PutUserPolicy",
                 lambda: i.put_user_policy(UserName=BACKDOOR_USER, PolicyName=f"{PREFIX}-inline",
                                           PolicyDocument=json.dumps(god)))

    def phase5_evasion(self) -> None:
        self.phase(5, "Defence evasion", "Defense Evasion  T1562.007 / T1562.008",
                   "Open remote-admin ports to the world, then blind CloudTrail. The trail targeted is a\n"
                   "  throwaway one this script created; your real trails are never touched.",
                   "HIGH: AuthorizeSecurityGroupIngress, PutEventSelectors, UpdateTrail;  "
                   "CRITICAL: StopLogging, DeleteTrail")
        p = "5 Evasion"
        e = self.ec2
        sg: dict = {}

        def _create_sg():
            vpcs = e.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"] \
                or e.describe_vpcs()["Vpcs"]
            kwargs = {"VpcId": vpcs[0]["VpcId"]} if vpcs else {}
            r = e.create_security_group(
                GroupName=SG_NAME, Description="Simulation SG - safe to delete", **kwargs,
                TagSpecifications=[{"ResourceType": "security-group", "Tags": TAGS}])
            sg["id"] = r["GroupId"]
        self.act(p, "create a security group", "CreateSecurityGroup", _create_sg)

        def _open_port(port: int):
            if "id" not in sg:
                raise RuntimeError("security group not created — skipping port rule")
            e.authorize_security_group_ingress(
                GroupId=sg["id"],
                IpPermissions=[{"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0",
                                              "Description": "sim - delete me"}]}])

        for port, name in ((22, "SSH"), (3389, "RDP")):
            self.act(p, f"open {name} ({port}) to 0.0.0.0/0", "AuthorizeSecurityGroupIngress",
                     lambda port=port: _open_port(port))

        # --- throwaway trail -------------------------------------------------
        t, s3 = self.trail_name, self.s3
        assert t.startswith(TRAIL_PREFIX)  # never operate on anyone else's trail

        def _make_trail():
            create_bucket(s3, self.log_bucket, self.region)
            # Wildcard resource on the Write statement so UpdateTrail with
            # any S3KeyPrefix still satisfies CloudTrail's bucket-policy check.
            s3.put_bucket_policy(Bucket=self.log_bucket, Policy=json.dumps({
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "AclCheck", "Effect": "Allow",
                     "Principal": {"Service": "cloudtrail.amazonaws.com"},
                     "Action": "s3:GetBucketAcl",
                     "Resource": f"arn:aws:s3:::{self.log_bucket}"},
                    {"Sid": "Write", "Effect": "Allow",
                     "Principal": {"Service": "cloudtrail.amazonaws.com"},
                     "Action": "s3:PutObject",
                     "Resource": f"arn:aws:s3:::{self.log_bucket}/*",
                     "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}},
                ]}))
            self.ct.create_trail(Name=t, S3BucketName=self.log_bucket,
                                 IsMultiRegionTrail=False, IncludeGlobalServiceEvents=False)
        self.act(p, "create a throwaway trail (setup)", "CreateTrail", _make_trail,
                 detail="also creates its log bucket + policy")
        self.act(p, "start logging (setup)", "StartLogging", lambda: self.ct.start_logging(Name=t))
        self.act(p, "log read-only events only", "PutEventSelectors",
                 lambda: self.ct.put_event_selectors(
                     TrailName=t,
                     EventSelectors=[{"ReadWriteType": "ReadOnly", "IncludeManagementEvents": True}]))
        self.act(p, "redirect the log prefix", "UpdateTrail",
                 lambda: self.ct.update_trail(Name=t, S3KeyPrefix="sim-redirect"))
        self.act(p, "stop logging", "StopLogging", lambda: self.ct.stop_logging(Name=t))
        self.act(p, "delete the trail", "DeleteTrail", lambda: self.ct.delete_trail(Name=t))

    def phase6_collection(self) -> None:
        self.phase(6, "Collection and exposure", "Collection / Exfiltration  T1530",
                   "Stage 'sensitive' data in a bucket and attach a policy sharing it with an outside account.",
                   "HIGH: PutBucketPolicy (S3 Security Modification)")
        p = "6 Collection"
        s3, b = self.s3, self.data_bucket
        self.act(p, "create a staging bucket", "CreateBucket", lambda: create_bucket(s3, b, self.region))
        for key, body in (("customers.csv", "id,name\n1,SIMULATED\n"),
                          ("payroll.csv", "id,amount\n1,0\n"),
                          ("secrets.txt", "this is simulated demo data\n")):
            self.act(p, f"stage {key}", "PutObject",
                     lambda key=key, body=body: s3.put_object(Bucket=b, Key=key, Body=body.encode()))

        def _share():
            def doc(principal):
                return json.dumps({"Version": "2012-10-17", "Statement": [{
                    "Sid": "SimExternalShare", "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{principal}:root"},
                    "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": [f"arn:aws:s3:::{b}", f"arn:aws:s3:::{b}/*"]}]})
            try:
                s3.put_bucket_policy(Bucket=b, Policy=doc(EXTERNAL_ACCOUNT))
            except ClientError:
                # S3 rejected the fake external account: fall back to your own account
                # (the PutBucketPolicy event is what the platform detects either way).
                s3.put_bucket_policy(Bucket=b, Policy=doc(self.account))
        self.act(p, "share the bucket with an outside account", "PutBucketPolicy", _share)
        self.act(p, "list what is exposed", "ListObjects", lambda: s3.list_objects_v2(Bucket=b))

    # -- driver ------------------------------------------------------------

    def run(self) -> None:
        self.names()
        if not self.dry:
            # Leftovers from a crashed earlier run would collide with fixed names; clear them quietly.
            sweep(self.sess, self.account, self.region, quiet=True)
        try:
            self.phase0_setup()
            self.phase1_recon()
            self.phase2_initial_access()
            self.phase3_persistence()
            self.phase4_privesc()
            self.phase5_evasion()
            self.phase6_collection()
        except KeyboardInterrupt:
            out(red("\n  Interrupted: cleaning up before exit..."))
        finally:
            if not self.dry:
                self.maybe_seed_ioc()
                if self.args.keep:
                    out(f"\n  {yellow('--keep')} set: resources left in place. Remove with --cleanup.")
                else:
                    sweep(self.sess, self.account, self.region)
        self.summary()

    def maybe_seed_ioc(self) -> None:
        if not self.args.seed_ioc:
            return
        try:
            ip = get_public_ip() if self.args.seed_ioc == "auto" else self.args.seed_ioc
            new = db_seed_ioc(ip)
            out(f"\n  {green('[OK]')} IOC {ip} {'inserted' if new else 'already present'} "
                f"(source '{IOC_SOURCE}'): every event now also correlates against threat intel")
        except Exception as exc:
            out(f"\n  {yellow('[WARN]')} could not seed IOC: {str(exc)[:100]}")

    def summary(self) -> None:
        out(f"\n{cyan('=' * 70)}\n  {bold('Summary')}\n{cyan('=' * 70)}")
        counts: dict[str, int] = {}
        for r in self.rows:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        out("  " + "   ".join(f"{k}: {v}" for k, v in counts.items()))

        flagged: dict[tuple, str] = {}
        for r in self.rows:
            if r["sev"] != "-" and r["status"] in ("PLAN", "OK", "OK*", "DENIED"):
                flagged.setdefault((r["event"], r["sev"], r["tid"]), r["phase"])
        order = {"CRITICAL*": 0, "CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}
        out(f"\n  {bold('Incidents the platform should raise')} "
            f"{dim('(deduplicated by event + source IP)')}")
        for (event, sev, tid), phase in sorted(flagged.items(), key=lambda x: (order.get(x[0][1], 9), x[0][0])):
            out(f"    {sev:<9} {tid:<10} {event:<30} {dim(phase)}")
        out(f"  {dim('* honeytoken: CRITICAL even though the call was denied. Read-only recon is not flagged.')}")

        if self.dry:
            out(f"\n  {yellow('DRY-RUN')}: no AWS calls were made. Add {bold('--execute')} to run for real.")
            return
        out(f"""
  {bold('Next')}
    1. CloudTrail takes ~5-15 min to deliver these events (IAM events appear in us-east-1).
    2. Then in the dashboard:  Incident Response -> Sync Detections
       (or rerun this script with --wait --sync to automate steps 1-2).
    3. Look at: Incident Response, Honeytokens, MITRE ATT&CK, Campaigns (one campaign:
       same IP, same actor), Coverage Map.
    4. Events stay in CloudTrail after cleanup; the AWS resources are already gone.
    5. Note: the honeytoken hits promote YOUR public IP into the IOC table (by design), so
       afterwards all your events look like threat-intel matches. Reset everything with
       python simulate/simulate_killchain.py --cleanup
""")


# ---------------------------------------------------------------------------
# Stateless cleanup sweep: removes everything named sim-kc-*
# ---------------------------------------------------------------------------

def _try(label: str, fn) -> None:
    try:
        fn()
        out(f"    {green('removed')}  {label}")
    except ClientError as exc:
        code = err_code(exc)
        if code in ("NoSuchEntity", "NoSuchBucket", "InvalidGroup.NotFound", "TrailNotFoundException",
                    "NoSuchEntityException", "404"):
            return
        out(f"    {red('failed ')}  {label}: {code}")


def sweep(sess, account: str, region: str, include_db: bool = False, quiet: bool = False) -> None:
    global _MUTE
    prev, _MUTE = _MUTE, quiet
    try:
        _sweep(sess, account, region, include_db)
    finally:
        _MUTE = prev


def _sweep(sess, account: str, region: str, include_db: bool) -> None:
    out(f"\n{cyan('-' * 70)}\n  {bold('Cleanup')}: removing sim-kc-* resources\n{cyan('-' * 70)}")
    iam, ec2, s3 = sess.client("iam"), sess.client("ec2"), sess.client("s3")
    ct = sess.client("cloudtrail")

    # 1. trails created by this tool (and only those)
    try:
        for tr in ct.describe_trails(includeShadowTrails=False).get("trailList", []):
            if tr["Name"].startswith(TRAIL_PREFIX):
                _try(f"trail {tr['Name']} (stop)", lambda n=tr["Name"]: ct.stop_logging(Name=n))
                _try(f"trail {tr['Name']}", lambda n=tr["Name"]: ct.delete_trail(Name=n))
    except ClientError as exc:
        out(f"    {red('failed ')}  list trails: {err_code(exc)}")

    # 2. buckets (empty first)
    try:
        for b in s3.list_buckets().get("Buckets", []):
            if not b["Name"].startswith(f"{PREFIX}-{account}-"):
                continue
            name = b["Name"]
            try:
                for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
                    objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
                    if objs:
                        s3.delete_objects(Bucket=name, Delete={"Objects": objs})
            except ClientError:
                pass
            _try(f"bucket {name}", lambda n=name: s3.delete_bucket(Bucket=n))
    except ClientError as exc:
        out(f"    {red('failed ')}  list buckets: {err_code(exc)}")

    # 3. security groups
    try:
        for g in ec2.describe_security_groups(
                Filters=[{"Name": "group-name", "Values": [SG_NAME]}])["SecurityGroups"]:
            _try(f"security group {g['GroupId']}",
                 lambda gid=g["GroupId"]: ec2.delete_security_group(GroupId=gid))
    except ClientError as exc:
        out(f"    {red('failed ')}  list security groups: {err_code(exc)}")

    # 4. IAM users
    for user in (BACKDOOR_USER, DECOY_USER):
        try:
            iam.get_user(UserName=user)
        except ClientError:
            continue
        _try(f"user {user}: login profile", lambda u=user: iam.delete_login_profile(UserName=u))
        try:
            for k in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
                _try(f"user {user}: access key {k['AccessKeyId']}",
                     lambda u=user, kid=k["AccessKeyId"]: iam.delete_access_key(UserName=u, AccessKeyId=kid))
            for p in iam.list_attached_user_policies(UserName=user)["AttachedPolicies"]:
                _try(f"user {user}: detach {p['PolicyName']}",
                     lambda u=user, a=p["PolicyArn"]: iam.detach_user_policy(UserName=u, PolicyArn=a))
            for pn in iam.list_user_policies(UserName=user)["PolicyNames"]:
                _try(f"user {user}: inline {pn}",
                     lambda u=user, n=pn: iam.delete_user_policy(UserName=u, PolicyName=n))
            for g in iam.list_groups_for_user(UserName=user)["Groups"]:
                _try(f"user {user}: leave {g['GroupName']}",
                     lambda u=user, gn=g["GroupName"]: iam.remove_user_from_group(GroupName=gn, UserName=u))
        except ClientError as exc:
            out(f"    {red('failed ')}  user {user} detail cleanup: {err_code(exc)}")
        _try(f"user {user}", lambda u=user: iam.delete_user(UserName=u))

    # 5. group, then policy (existence checked first so a clean account sees no failed calls)
    try:
        iam.get_group(GroupName=GROUP_NAME)
        _try(f"group {GROUP_NAME}", lambda: iam.delete_group(GroupName=GROUP_NAME))
    except ClientError:
        pass
    arn = f"arn:aws:iam::{account}:policy/{POLICY_NAME}"
    try:
        iam.get_policy(PolicyArn=arn)
        for v in iam.list_policy_versions(PolicyArn=arn)["Versions"]:
            if not v["IsDefaultVersion"]:
                _try(f"policy version {v['VersionId']}",
                     lambda vid=v["VersionId"]: iam.delete_policy_version(PolicyArn=arn, VersionId=vid))
        _try(f"policy {POLICY_NAME}", lambda: iam.delete_policy(PolicyArn=arn))
    except ClientError:
        pass  # policy absent

    # 6. platform DB rows: only on explicit --cleanup.  The auto-cleanup at the end of a
    #    run must LEAVE the honeytokens and IOC in place, because detection happens later,
    #    after CloudTrail delivers the events.
    if include_db:
        try:
            out(f"    {green('removed')}  {db_remove_honeytokens_and_ioc()}")
        except Exception as exc:
            out(f"    {yellow('skipped')}  platform DB cleanup ({str(exc)[:60]})")
    else:
        out(f"    {dim('kept     honeytokens + IOC in the platform DB (needed for detection;')}")
        out(f"    {dim('         remove them later with: python simulate/simulate_killchain.py --cleanup)')}")


# ---------------------------------------------------------------------------
# --wait / --sync
# ---------------------------------------------------------------------------

def wait_for_cloudtrail(kc: KillChain, minutes: int) -> bool:
    out(f"\n  Waiting for CloudTrail to deliver the events (up to {minutes} min)...")
    targets = {
        "trail events (region)": (kc.sess.client("cloudtrail", region_name=kc.region), kc.trail_name),
        "IAM events (us-east-1)": (kc.sess.client("cloudtrail", region_name="us-east-1"), BACKDOOR_USER),
    }
    pending = dict(targets)
    deadline = time.time() + minutes * 60
    while pending and time.time() < deadline:
        for label, (client, resource) in list(pending.items()):
            try:
                ev = client.lookup_events(
                    LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": resource}],
                    StartTime=kc.started, MaxResults=5).get("Events", [])
            except (ClientError, BotoCoreError):
                ev = []
            if ev:
                out(f"    {green('visible')}  {label}")
                del pending[label]
        if pending:
            left = int((deadline - time.time()) / 60)
            out(f"    {dim(f'still waiting on {len(pending)} source(s), ~{left} min left')}")
            time.sleep(30)
    if pending:
        out(f"  {yellow('Timed out')}: some events are not visible yet. Sync again in a few minutes.")
        return False
    time.sleep(60)  # let the rest of the batch land
    return True


def call_sync(url: str) -> None:
    import requests
    out(f"\n  POST {url}")
    try:
        r = requests.post(url, timeout=180)
        data = r.json()
        out(f"    {green('OK') if r.ok else red('HTTP ' + str(r.status_code))}  "
            f"events={data.get('events_analyzed')} findings={data.get('behavioral_findings')} "
            f"ioc_alerts={data.get('ioc_alerts')} new_incidents={data.get('new_records_saved')} "
            f"total={data.get('total_incidents')}")
    except Exception as exc:
        out(f"    {red('failed')}: {str(exc)[:100]}  (is the Flask backend running on :5000?)")


# ---------------------------------------------------------------------------
# Pre-flight permission check
# ---------------------------------------------------------------------------

_REQUIRED_PERMISSIONS = [
    # (service, action, resource_description, test_lambda)
    ("iam",  "iam:CreateUser",                   "sim-kc-* users",
     lambda iam, **_: iam.create_user(UserName="sim-kc-preflight-probe") or True),
    ("iam",  "iam:DeleteUser",                   "sim-kc-* users",
     lambda iam, **_: iam.delete_user(UserName="sim-kc-preflight-probe") or True),
    ("iam",  "iam:CreateLoginProfile",           "sim-kc-* users",   None),
    ("iam",  "iam:CreateAccessKey",              "sim-kc-* users",   None),
    ("iam",  "iam:AttachUserPolicy",             "sim-kc-* users",   None),
    ("iam",  "iam:PutUserPolicy",                "sim-kc-* users",   None),
    ("iam",  "iam:CreateGroup",                  "sim-kc-* groups",  None),
    ("iam",  "iam:AddUserToGroup",               "sim-kc-* groups",  None),
    ("iam",  "iam:CreatePolicy",                 "sim-kc-* policies",None),
    ("iam",  "iam:CreatePolicyVersion",          "sim-kc-* policies",None),
    ("ec2",  "ec2:CreateSecurityGroup",          "default VPC",      None),
    ("ec2",  "ec2:AuthorizeSecurityGroupIngress","sim-kc-* SGs",     None),
    ("ec2",  "ec2:DeleteSecurityGroup",          "sim-kc-* SGs",     None),
    ("s3",   "s3:CreateBucket",                  "sim-kc-* buckets", None),
    ("s3",   "s3:PutBucketPolicy",               "sim-kc-* buckets", None),
    ("s3",   "s3:DeleteBucket",                  "sim-kc-* buckets", None),
    ("cloudtrail", "cloudtrail:CreateTrail",     "sim-kc-* trails",  None),
    ("cloudtrail", "cloudtrail:StartLogging",    "sim-kc-* trails",  None),
    ("cloudtrail", "cloudtrail:StopLogging",     "sim-kc-* trails",  None),
    ("cloudtrail", "cloudtrail:PutEventSelectors","sim-kc-* trails", None),
    ("cloudtrail", "cloudtrail:UpdateTrail",     "sim-kc-* trails",  None),
    ("cloudtrail", "cloudtrail:DeleteTrail",     "sim-kc-* trails",  None),
]

_INLINE_POLICY = """{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SimulationKillChain",
      "Effect": "Allow",
      "Action": [
        "iam:CreateUser", "iam:DeleteUser",
        "iam:CreateLoginProfile", "iam:DeleteLoginProfile",
        "iam:CreateAccessKey", "iam:DeleteAccessKey", "iam:ListAccessKeys",
        "iam:AttachUserPolicy", "iam:DetachUserPolicy",
        "iam:ListAttachedUserPolicies",
        "iam:PutUserPolicy", "iam:DeleteUserPolicy", "iam:ListUserPolicies",
        "iam:CreateGroup", "iam:DeleteGroup", "iam:GetGroup",
        "iam:AddUserToGroup", "iam:RemoveUserFromGroup", "iam:ListGroupsForUser",
        "iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy",
        "iam:CreatePolicyVersion", "iam:DeletePolicyVersion",
        "iam:ListPolicyVersions",
        "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup",
        "ec2:AuthorizeSecurityGroupIngress", "ec2:RevokeSecurityGroupIngress",
        "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs", "ec2:DescribeSubnets",
        "s3:CreateBucket", "s3:DeleteBucket", "s3:PutBucketPolicy",
        "s3:PutObject", "s3:DeleteObject", "s3:ListBucketVersions",
        "s3:DeleteObjectVersion", "s3:ListObjectsV2",
        "cloudtrail:CreateTrail", "cloudtrail:StartLogging",
        "cloudtrail:StopLogging", "cloudtrail:PutEventSelectors",
        "cloudtrail:UpdateTrail", "cloudtrail:DeleteTrail",
        "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus"
      ],
      "Resource": "*",
      "Condition": {
        "StringLike": {
          "aws:RequestedRegion": "*"
        }
      }
    }
  ]
}"""


def _preflight_check(kc: "KillChain") -> None:
    """
    Probe CreateUser/DeleteUser to infer whether the executing identity
    has the permissions the simulation needs.  If CreateUser succeeds the
    cleanup deletes the probe user immediately.  If it fails we print the
    exact inline policy to attach and ask whether to continue anyway.
    """
    out()
    out(dim("  Checking permissions (CreateUser probe)..."))

    iam = kc.iam
    probe = "sim-kc-preflight-probe"
    has_iam = False

    try:
        iam.create_user(UserName=probe)
        iam.delete_user(UserName=probe)
        has_iam = True
    except ClientError as exc:
        code = err_code(exc)
        if code in ("AccessDenied", "AccessDeniedException"):
            has_iam = False
        else:
            has_iam = True   # unexpected error — assume permissions OK

    if has_iam:
        out(green("  ✓  IAM permissions look good (CreateUser probe succeeded)"))
        return

    # Missing permissions — print exact policy and offer to continue
    out()
    out(red("  ✗  MISSING PERMISSIONS") + "  — phases 0, 2, 3, 4, 5, 6 will FAIL")
    out()
    out("  To run the full simulation, attach this inline policy to the")
    out(f"  {bold(kc.sess.client('iam').get_user()['User']['UserName'])} IAM user:")
    out()
    out(f"  AWS Console → IAM → Users → <your user> → Add permissions →")
    out(f"  Create inline policy → JSON tab → paste the following:")
    out()
    # Print the policy indented for readability
    for line in _INLINE_POLICY.strip().splitlines():
        out("  " + line)
    out()
    out(dim("  (The policy name can be anything, e.g. 'KillChainSimulation')"))
    out()
    out(yellow("  Phases that will still work without these permissions:"))
    out(yellow("  Phase 1 (Recon) — all 8 Describe*/List* calls will succeed"))
    out(yellow("  Phase 0 partial — honeytokens ARE registered in the platform DB"))
    out()
    out("  Continue anyway? Only Phase 1 will produce detectable events. [y/N] ",
        end="")
    answer = input().strip().lower()
    if answer != "y":
        out("  Aborted. Grant the permissions above and re-run with --execute.")
        sys.exit(0)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Narrated AWS kill-chain simulation (Operation Stolen Key).")
    ap.add_argument("--execute", action="store_true", help="Make real AWS calls (default: dry-run).")
    ap.add_argument("--cleanup", action="store_true", help="Sweep and remove all sim-kc-* resources, then exit.")
    ap.add_argument("--keep", action="store_true", help="Do not auto-clean at the end of an --execute run.")
    ap.add_argument("--step", action="store_true", help="Pause for Enter between phases (live demos).")
    ap.add_argument("--pace", type=float, default=0.8, help="Seconds between API calls (default 0.8).")
    ap.add_argument("--wait", action="store_true", help="After the run, poll until CloudTrail shows the events.")
    ap.add_argument("--wait-minutes", type=int, default=20, help="Max minutes for --wait (default 20).")
    ap.add_argument("--sync", action="store_true", help="After waiting, call POST /incidents/sync on the backend.")
    ap.add_argument("--backend", default="http://127.0.0.1:5000", help="Backend base URL for --sync.")
    ap.add_argument("--seed-ioc", nargs="?", const="auto", metavar="IP",
                    help="Insert an IP (default: your public IP) as a threat-intel IOC so events also correlate.")
    ap.add_argument("--no-register", action="store_true", help="Do not auto-register honeytokens in the platform DB.")
    ap.add_argument("--profile", default=None, help="AWS profile name.")
    ap.add_argument("--yes", action="store_true", help="Skip the confirmation prompt.")
    args = ap.parse_args(argv)

    out()
    out(bold("  Operation Stolen Key: AWS kill-chain simulation"))
    out(f"  Region : {AWS_REGION}")
    out(f"  Mode   : {'CLEANUP' if args.cleanup else 'EXECUTE (real AWS calls)' if args.execute else 'DRY-RUN (no AWS calls)'}")

    if args.cleanup:
        kc = KillChain(args)
        kc.connect()
        kc.whoami()
        sweep(kc.sess, kc.account, kc.region, include_db=True)
        return 0

    kc = KillChain(args)
    if args.execute:
        kc.connect()
        kc.whoami()
        _preflight_check(kc)
        if not args.yes:
            out(f"\n  {yellow('This creates real (temporary) IAM users, a security group open to 0.0.0.0/0,')}")
            out(f"  {yellow('S3 buckets and a throwaway CloudTrail trail in the account above, then removes them.')}")
            if input("  Proceed? [y/N] ").strip().lower() != "y":
                out("  Aborted.")
                return 0
        kc.started = datetime.now(timezone.utc)
    kc.run()

    if args.execute and args.wait:
        ok = wait_for_cloudtrail(kc, args.wait_minutes)
        if args.sync and ok:
            call_sync(f"{args.backend.rstrip('/')}/incidents/sync")
    elif args.sync:
        call_sync(f"{args.backend.rstrip('/')}/incidents/sync")
    return 0


if __name__ == "__main__":
    sys.exit(main())

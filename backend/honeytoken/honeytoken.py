"""
Honeytoken Module
-----------------
Honeytokens are decoy AWS credentials, usernames, or bucket names that
should never appear in legitimate activity.  Any CloudTrail event that
references a registered honeytoken value is treated as CRITICAL —
regardless of whether the API call succeeded or failed — because even
an AccessDenied response proves an attacker tried to use the credential.

Table: honeytokens
  id          INT PK AUTO_INCREMENT
  token_type  VARCHAR(50)   -- 'access_key_id' | 'iam_username' | 'bucket_name'
  token_value VARCHAR(255)  -- the decoy value to watch for
  label       VARCHAR(255)  -- human-readable description
  created_at  TIMESTAMP

Usage
-----
  from backend.honeytoken.honeytoken import (
      add_honeytoken,
      list_honeytokens,
      delete_honeytoken,
      is_honeytoken,
  )
"""
from datetime import datetime
from backend.database.db import engine
from sqlalchemy import text

VALID_TYPES = ("access_key_id", "iam_username", "bucket_name")


# ---------------------------------------------------------------------------
# CRUD helpers
# ---------------------------------------------------------------------------

def add_honeytoken(token_type: str, token_value: str, label: str = "") -> dict:
    """
    Register a new honeytoken.

    Parameters
    ----------
    token_type  : one of 'access_key_id', 'iam_username', 'bucket_name'
    token_value : the decoy value (e.g. 'AKIAIOSFODNN7EXAMPLE')
    label       : optional human-readable description

    Returns the new row as a dict.
    Raises ValueError for invalid token_type or missing token_value.
    """
    token_type  = token_type.strip().lower()
    token_value = token_value.strip()

    if token_type not in VALID_TYPES:
        raise ValueError(
            f"Invalid token_type '{token_type}'. "
            f"Allowed: {VALID_TYPES}"
        )
    if not token_value:
        raise ValueError("token_value must not be empty.")

    with engine.begin() as conn:
        result = conn.execute(
            text("""
                INSERT INTO honeytokens (token_type, token_value, label)
                VALUES (:token_type, :token_value, :label)
            """),
            {
                "token_type":  token_type,
                "token_value": token_value,
                "label":       label or "",
            }
        )
        new_id = result.lastrowid

        row = conn.execute(
            text("SELECT id, token_type, token_value, label, created_at FROM honeytokens WHERE id = :id"),
            {"id": new_id}
        ).mappings().first()

    r = dict(row)
    if isinstance(r.get("created_at"), datetime):
        r["created_at"] = r["created_at"].isoformat()
    return r


def list_honeytokens() -> list:
    """Return all registered honeytokens, most recent first."""
    with engine.connect() as conn:
        result = conn.execute(
            text("""
                SELECT id, token_type, token_value, label, created_at
                FROM honeytokens
                ORDER BY id DESC
            """)
        )
        rows = []
        for row in result.mappings().all():
            r = dict(row)
            if isinstance(r.get("created_at"), datetime):
                r["created_at"] = r["created_at"].isoformat()
            rows.append(r)
    return rows


def delete_honeytoken(token_id: int) -> bool:
    """
    Delete a honeytoken by ID.
    Returns True if a row was deleted, False if the ID was not found.
    """
    with engine.begin() as conn:
        result = conn.execute(
            text("DELETE FROM honeytokens WHERE id = :id"),
            {"id": token_id}
        )
    return result.rowcount > 0


# ---------------------------------------------------------------------------
# Detection helper
# ---------------------------------------------------------------------------

def is_honeytoken(event: dict) -> dict | None:
    """
    Check whether a CloudTrail event references any registered honeytoken.

    Checks three places in the event:
      1. userIdentity.accessKeyId   → matches token_type 'access_key_id'
      2. userIdentity.userName      → matches token_type 'iam_username'
      3. requestParameters bucket   → matches token_type 'bucket_name'

    Returns the matched honeytoken row (dict) if found, None otherwise.

    This function intentionally checks ALL events, including those with
    an error_code, because even a failed attempt to use a honeytoken
    credential is a confirmed trigger.
    """
    tokens = list_honeytokens()
    if not tokens:
        return None

    # Build lookups keyed by type for O(1) check
    by_type: dict[str, set] = {t: set() for t in VALID_TYPES}
    token_map: dict[str, dict] = {}  # value -> row

    for tok in tokens:
        ttype = tok["token_type"]
        tval  = tok["token_value"]
        by_type[ttype].add(tval)
        token_map[tval] = tok

    # 1. Access key ID
    access_key_id = (
        event.get("access_key_id")
        or event.get("user_identity_access_key_id")
        or ""
    )
    if access_key_id and access_key_id in by_type["access_key_id"]:
        return token_map[access_key_id]

    # 2. IAM username  (from event["username"] which we extract in the analyzer)
    username = event.get("username") or ""
    if username and username in by_type["iam_username"]:
        return token_map[username]

    # 3. Bucket name from requestParameters
    req_params = event.get("request_parameters") or {}
    if isinstance(req_params, dict):
        bucket_name = req_params.get("bucketName") or req_params.get("BucketName") or ""
        if bucket_name and bucket_name in by_type["bucket_name"]:
            return token_map[bucket_name]

    return None

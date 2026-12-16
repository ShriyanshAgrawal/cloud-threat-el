"""Prowler parser: schema detection, loud failure and an optional real sample."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from eval.compare_prowler import (
    LEGACY,
    OCSF,
    ProwlerSchemaError,
    compare,
    detect_schema,
    load_prowler,
    load_prowler_with_schema,
)

OCSF_ITEM = {
    "status_code": "FAIL",
    "finding_info": {"uid": "x"},
    "metadata": {"event_code": "s3_bucket_versioning"},
    "resources": [{"uid": "arn:aws:s3:::mscan-demo-a", "name": "mscan-demo-a"}],
    "cloud": {"region": "us-east-1"},
}
LEGACY_ITEM = {
    "CheckID": "ec2_securitygroup_open",
    "Status": "FAIL",
    "ServiceName": "ec2",
    "ResourceId": "sg-1",
    "Region": "us-east-1",
}


def _write(tmp_path: Path, data) -> Path:
    path = tmp_path / "p.json"
    path.write_text(json.dumps(data))
    return path


def test_ocsf_detected_and_normalised(tmp_path, caplog) -> None:
    caplog.set_level(logging.INFO)
    schema, rows = load_prowler_with_schema(_write(tmp_path, [OCSF_ITEM]))
    assert schema == OCSF
    assert rows == [
        {
            "check_id": "s3_bucket_versioning",
            "service": "s3",
            "resource": "mscan-demo-a",
            "status": "FAIL",
            "region": "us-east-1",
        }
    ]
    assert "Detected Prowler schema 'ocsf'" in caplog.text


def test_legacy_detected_and_normalised(tmp_path, caplog) -> None:
    caplog.set_level(logging.INFO)
    schema, rows = load_prowler_with_schema(_write(tmp_path, [LEGACY_ITEM]))
    assert schema == LEGACY
    assert rows[0]["service"] == "ec2" and rows[0]["resource"] == "sg-1"
    assert rows[0]["region"] == "us-east-1"
    assert "Detected Prowler schema 'legacy'" in caplog.text


def test_ocsf_service_falls_back_when_uid_is_not_an_arn(tmp_path) -> None:
    item = {**OCSF_ITEM, "resources": [{"uid": "sg-9", "name": "sg-9"}]}
    assert load_prowler(_write(tmp_path, [item]))[0]["service"] == "s3"  # from check id


def test_single_finding_file_is_accepted(tmp_path) -> None:
    assert len(load_prowler(_write(tmp_path, LEGACY_ITEM))) == 1


@pytest.mark.parametrize(
    "data",
    [
        [{"foo": 1}],  # unknown keys
        [OCSF_ITEM, {"Status": "FAIL"}],  # one bad entry
        {"findings": [LEGACY_ITEM]},  # a wrapper we do not know
        "text",
        [3],
    ],
)
def test_unknown_schema_fails_loudly(tmp_path, data) -> None:
    with pytest.raises(ProwlerSchemaError):
        load_prowler(_write(tmp_path, data))


def test_mixed_schemas_are_rejected(tmp_path) -> None:
    with pytest.raises(ProwlerSchemaError, match="mixes"):
        load_prowler(_write(tmp_path, [OCSF_ITEM, LEGACY_ITEM]))


def test_error_names_the_keys_it_saw(tmp_path) -> None:
    with pytest.raises(ProwlerSchemaError, match="bar"):
        load_prowler(_write(tmp_path, [{"bar": 1}]))


def test_empty_file_is_not_an_error_but_is_flagged(tmp_path, caplog) -> None:
    assert load_prowler_with_schema(_write(tmp_path, [])) == ("empty", [])
    assert "no findings" in caplog.text


def test_detect_schema_ignores_non_dicts() -> None:
    assert detect_schema("x") is None and detect_schema({"status_code": "FAIL"}) is None


def test_vpc_and_ec2_are_compared_together() -> None:
    ours = [{"check_id": "a", "service": "vpc", "resource": "vpc-1", "status": "FAIL"}]
    theirs = [
        {"check_id": "b", "service": "ec2", "resource": "vpc-1", "status": "FAIL"}
    ]
    assert compare(ours, theirs)["overlap"] == 1


REAL = Path("eval/prowler_output/real_sample.json")


@pytest.mark.skipif(not REAL.exists(), reason="no eval/prowler_output/real_sample.json")
def test_real_sample_loads_with_a_known_schema() -> None:
    schema, rows = load_prowler_with_schema(REAL)
    assert schema in {OCSF, LEGACY}
    assert rows, "real sample parsed to zero findings"
    for row in rows:
        assert row["check_id"], row
        assert row["resource"], row
        assert row["service"], row
        assert row["status"] in {"PASS", "FAIL", "MANUAL", "MUTED", "INFO"}, row

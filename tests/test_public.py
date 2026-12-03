"""Public smoke tests for roles anywhere style issuance."""

from __future__ import annotations

import pytest

from rolesany import (
    STAGES,
    anchors,
    clamp_duration,
    decode_request,
    encode_request,
    evaluate,
    parse_arn,
    profiles,
)

REQUEST = {
    "anchor": "ta-1",
    "profile": "standard",
    "role": "ops",
    "duration": 1200,
    "tags": ["team"],
}


def test_anchor_table_and_profile_ceilings() -> None:
    table = anchors()
    assert table["ta-1"]["enabled"] is True
    assert table["ta-2"]["enabled"] is False
    assert anchors("ta-1")["account"] == "123456789012"
    with pytest.raises(ValueError):
        anchors("ta-9")
    standard = profiles()
    assert (standard["max_duration"], standard["role"]) == (3600, "ops")
    assert standard["required"] == ["team"]
    emergency = profiles("emergency")
    assert (emergency["max_duration"], emergency["role"]) == (900, "deploy")
    assert emergency["required"] == ["team", "ticket"]
    assert clamp_duration(10) == 60
    assert clamp_duration(99999) == 3600
    assert clamp_duration(500, "emergency") == 500
    assert clamp_duration(5000, "emergency") == 900


def test_parse_arn_keeps_colons_inside_the_resource() -> None:
    parsed = parse_arn("arn:aws:iam::123456789012:role/ops")
    assert parsed["partition"] == "aws"
    assert parsed["service"] == "iam"
    assert parsed["account"] == "123456789012"
    assert parsed["resource"] == "role/ops"
    deep = parse_arn("arn:aws:iam::123456789012:role/path:name")
    assert deep["resource"] == "role/path:name"
    assert parse_arn("arn:aws:iam::123456789012:user/ann")["resource"] == "user/ann"
    for bad in (
        "arn:aws:iam::123456789012:policy/x",
        "arn:aws:iam",
        "x:aws:iam::1:role/a",
        "arn:aws:iam:::role/a",
    ):
        with pytest.raises(ValueError):
            parse_arn(bad)


def test_request_blob_is_six_bytes() -> None:
    blob = encode_request(REQUEST)
    assert len(blob) == 6
    assert decode_request(blob) == REQUEST
    assert encode_request(decode_request(blob)) == blob
    with pytest.raises(ValueError):
        encode_request(dict(REQUEST, duration=70000))
    with pytest.raises(ValueError):
        decode_request(bytes([1, 1, 9, 0, 10, 0]))
    with pytest.raises(ValueError):
        decode_request(bytes([1, 1, 1, 0, 10, 0x08]))
    with pytest.raises(ValueError):
        decode_request(blob[:-1])


def test_anchor_and_role_are_enforced() -> None:
    done = evaluate(REQUEST, 1000)
    assert done["state"] == "issued"
    assert done["stage"] == "settle"
    assert done["stages"] == list(STAGES)
    assert done["expires"] == 2200
    assert len(done["credential"]) == 64
    wrong_role = evaluate(dict(REQUEST, role="audit"), 1000)
    assert wrong_role["state"] == "rejected"
    assert wrong_role["stage"] == "role"
    assert wrong_role["reason"] == "role_mismatch"
    assert wrong_role["stages"] == ["parse", "anchor", "role"]
    disabled = evaluate(dict(REQUEST, anchor="ta-2"), 1000)
    assert disabled["stage"] == "anchor"
    assert disabled["reason"] == "anchor_disabled"
    assert disabled["expires"] is None


def test_duration_and_tags_are_bounded() -> None:
    assert evaluate(dict(REQUEST, duration=3600), 1000)["state"] == "issued"
    over = evaluate(dict(REQUEST, duration=3601), 1000)
    assert over["stage"] == "duration"
    assert over["reason"] == "duration_out_of_range"
    assert over["stages"] == ["parse", "anchor", "role", "duration"]
    short = evaluate(dict(REQUEST, duration=59), 1000)
    assert short["stage"] == "duration"
    no_tag = evaluate(dict(REQUEST, tags=["env"]), 1000)
    assert no_tag["stage"] == "tags"
    assert no_tag["reason"] == "missing_tag"
    assert no_tag["expires"] is None and no_tag["credential"] is None
    emergency = dict(REQUEST, profile="emergency", role="deploy", duration=600)
    assert evaluate(emergency, 1000)["stage"] == "tags"
    both = dict(emergency, tags=["team", "ticket"])
    assert evaluate(both, 1000)["state"] == "issued"
    assert evaluate(both, 1000)["expires"] == 1600
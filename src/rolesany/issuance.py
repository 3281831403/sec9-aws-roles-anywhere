"""Credential issuance through trust anchors, profiles and attribute tags.

A request blob is six bytes: an anchor code, a profile code, a role code, the
requested duration in seconds (two bytes, big endian) and a tag mask.  An ARN is
split into at most six fields so that the resource part may still contain a
colon, and only role and user resources are accepted.

An evaluation walks parse, anchor, role, duration, tags and settle.  The anchor
must be enabled, the role must be the one the profile names, the duration must
sit between one minute and the profile ceiling, and every tag the profile
requires must be present.  A refusal stops at its stage, trims the stage list
and reports neither an expiry nor a credential.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid roles anyware request"

ANCHORS = {
    "ta-1": {"account": "123456789012", "enabled": True},
    "ta-2": {"account": "210987654321", "enabled": False},
}
PROFILES = {
    "standard": {"max_duration": 3600, "role": "ops", "required": ("team",)},
    "emergency": {
        "max_duration": 900,
        "role": "deploy",
        "required": ("team", "ticket"),
    },
}
DEFAULT_PROFILE = "standard"
ANCHOR_CODES = {"ta-1": 1, "ta-2": 2}
PROFILE_CODES = {"standard": 1, "emergency": 2}
ROLE_CODES = {"ops": 1, "audit": 2, "deploy": 3}
TAGS = ("team", "env", "ticket")
STAGES = ("parse", "anchor", "role", "duration", "tags", "settle")
MIN_DURATION = 60
MAX_DURATION_FIELD = 65535
BLOB_LEN = 6


def _digest(label, data):
    return hashlib.sha256(label + b"|" + bytes(data)).digest()


def _profile(name):
    if name not in PROFILES:
        raise ValueError(ERROR)
    return PROFILES[name]


def _tag_mask(tags):
    total = 0
    for name in tags:
        if name not in TAGS:
            raise ValueError(ERROR)
        total |= 1 << TAGS.index(name)
    return total


def _fail(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    # The stage at which the request is refused has still been walked, so the
    # stage table ends on that stage (inclusive).
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    # A refusal never carries an expiry or a credential.
    result["expires"] = None
    result["credential"] = None
    return result


def anchors(anchor=None):
    """Report one trust anchor, or the whole table when none is named."""
    if anchor is None:
        return {name: dict(entry) for name, entry in ANCHORS.items()}
    if anchor not in ANCHORS:
        raise ValueError(ERROR)
    return dict(ANCHORS[anchor], id=anchor)


def profiles(profile=DEFAULT_PROFILE):
    """Report the duration ceiling, role and required tags of a profile."""
    entry = _profile(profile)
    return {
        "profile": profile,
        "max_duration": entry["max_duration"],
        "role": entry["role"],
        "required": list(entry["required"]),
        "blob_len": BLOB_LEN,
    }


def parse_arn(text):
    """Split an ARN into at most six fields, keeping colons in the resource."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    # maxsplit=5 yields at most six segments: every colon after the fifth one
    # stays inside the resource (e.g. role/path:name).
    parts = str(text).split(":", 5)
    if len(parts) != 6:
        raise ValueError(ERROR)
    arn_tag, partition, service, region, account, resource = parts
    if arn_tag != "arn" or not partition or not service or not account:
        raise ValueError(ERROR)
    kind, slash, resource_name = resource.partition("/")
    if kind not in ("role", "user") or not slash or not resource_name:
        raise ValueError(ERROR)
    return {
        "partition": partition,
        "service": service,
        "region": region,
        "account": account,
        "resource": resource,
    }


def encode_request(request):
    """Write the six byte request blob."""
    try:
        anchor = str(request["anchor"])
        profile = str(request["profile"])
        role = str(request["role"])
        duration = int(request["duration"])
        mask = _tag_mask(request["tags"])
    except (KeyError, TypeError, ValueError):
        # Any shape/conversion problem is a format error of the fixed blob.
        raise ValueError(ERROR) from None
    if anchor not in ANCHOR_CODES or profile not in PROFILE_CODES:
        raise ValueError(ERROR)
    if role not in ROLE_CODES:
        raise ValueError(ERROR)
    # The duration field is exactly two bytes: out of range is a format
    # error, never an OverflowError from the integer conversion.
    if not 0 <= duration <= MAX_DURATION_FIELD:
        raise ValueError(ERROR)
    return (
        bytes([ANCHOR_CODES[anchor], PROFILE_CODES[profile], ROLE_CODES[role]])
        + duration.to_bytes(2, "big")
        + bytes([mask])
    )


def decode_request(blob):
    """Read the six byte request blob, refusing unknown codes."""
    try:
        data = bytes(blob)
    except (TypeError, ValueError):
        raise ValueError(ERROR) from None
    if len(data) != BLOB_LEN:
        raise ValueError(ERROR)
    if data[0] not in (1, 2) or data[1] not in (1, 2) or data[2] not in (1, 2, 3):
        raise ValueError(ERROR)
    if data[5] & ~0x07:
        raise ValueError(ERROR)
    return {
        "anchor": {value: key for key, value in ANCHOR_CODES.items()}[data[0]],
        "profile": {value: key for key, value in PROFILE_CODES.items()}[data[1]],
        "role": {value: key for key, value in ROLE_CODES.items()}[data[2]],
        "duration": int.from_bytes(data[3:5], "big"),
        "tags": [name for bit, name in enumerate(TAGS) if data[5] & (1 << bit)],
    }


def clamp_duration(seconds, profile=DEFAULT_PROFILE):
    """Fit a requested duration between one minute and the profile ceiling."""
    entry = _profile(profile)
    return max(MIN_DURATION, min(int(seconds), entry["max_duration"]))


def issue(request, now=0):
    """Mint a credential for a request that already passed the checks."""
    profile = str(request["profile"])
    entry = _profile(profile)
    anchor = str(request["anchor"])
    role = str(request["role"])
    if anchor not in ANCHORS or not ANCHORS[anchor]["enabled"]:
        raise ValueError(ERROR)
    if role != entry["role"]:
        raise ValueError(ERROR)
    seconds = clamp_duration(request["duration"], profile)
    body = "%s|%s|%s|%d|%d" % (
        anchor,
        profile,
        role,
        int(now),
        seconds,
    )
    return {
        "key": _digest(b"rolesany-credential", body.encode("ascii"))[:32].hex(),
        "expires": int(now) + seconds,
        "duration": seconds,
        "account": ANCHORS[anchor]["account"],
    }


def evaluate(request, now):
    """Run the whole issuance gate against one request.

    The walk is strictly ordered parse -> anchor -> role -> duration -> tags
    -> settle.  The first refusing stage stops the walk: the stage table holds
    exactly the stages walked (including the refusing one), and the result
    carries neither an expiry nor a credential.  The same input always yields
    the same result.
    """
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "expires": None,
        "credential": None,
    }

    # Stage 1 — parse: the request has the fixed six-field shape, every code is
    # known and the duration fits the two-byte field.
    try:
        anchor = str(request["anchor"])
        profile = str(request["profile"])
        role = str(request["role"])
        duration = int(request["duration"])
        tags = list(request["tags"])
        stamp = int(now)
    except (KeyError, TypeError, ValueError):
        return _fail(result, "parse", "malformed_request")
    if anchor not in ANCHOR_CODES or profile not in PROFILE_CODES:
        return _fail(result, "parse", "malformed_request")
    if role not in ROLE_CODES or not 0 <= duration <= MAX_DURATION_FIELD:
        return _fail(result, "parse", "malformed_request")
    if not 0 <= stamp <= 0xFFFFFFFF:
        return _fail(result, "parse", "malformed_request")

    definition = PROFILES[profile]

    # Stage 2 — anchor: the anchor row must exist and its enabled flag must be
    # set; mere existence of the row is not enough (ta-2 is disabled).
    anchor_entry = ANCHORS.get(anchor)
    if anchor_entry is None or not anchor_entry["enabled"]:
        return _fail(result, "anchor", "anchor_disabled")

    # Stage 3 — role: the profile hard-codes its role; the request role must
    # match it exactly.  The role is not a free parameter.
    if role != definition["role"]:
        return _fail(result, "role", "role_mismatch")

    # Stage 4 — duration: one minute (60s) inclusive up to the profile's own
    # ceiling (standard 3600s, emergency 900s), inclusive.  No grace.
    if duration < MIN_DURATION or duration > definition["max_duration"]:
        return _fail(result, "duration", "duration_out_of_range")

    # Stage 5 — tags: every required tag must be present; extra tags are fine.
    missing = [name for name in definition["required"] if name not in tags]
    if missing:
        return _fail(result, "tags", "missing_tag")

    # Stage 6 — settle: all gates passed, mint the credential.
    minted = issue(
        {"anchor": anchor, "profile": profile, "role": role,
         "duration": duration, "tags": tags},
        stamp,
    )
    result["state"] = "issued"
    result["stage"] = "settle"
    result["stages"] = list(STAGES)
    result["expires"] = minted["expires"]
    result["credential"] = minted["key"]
    return result
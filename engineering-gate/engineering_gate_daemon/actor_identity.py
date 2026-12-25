"""Validation helpers for platform neutral actor identities."""
import re

_SID_RE = re.compile(r"S-1-(?:[0-9]+-){0,14}[0-9]+", re.ASCII)


def is_valid_sid(value):
    return type(value) is str and len(value) <= 184 and _SID_RE.fullmatch(value) is not None


def is_actor_id(value):
    return (type(value) is int and value >= 0) or is_valid_sid(value)

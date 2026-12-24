"""Portable strict contracts shared by Windows authority and worker."""
import re
from pathlib import PureWindowsPath

TARGET_RE = re.compile(r"[A-Za-z0-9_.@+-]+(?:/[A-Za-z0-9_.@+-]+)*\Z")
MAX_CONTENT_BYTES = 512 * 1024

def valid_target(target):
    if type(target) is not str or len(target) > 1024 or not TARGET_RE.fullmatch(target): return False
    if any(part in ("", ".", "..") for part in target.split("/")): return False
    if any(part.endswith((".", " ")) or ":" in part for part in target.split("/")): return False
    if any(PureWindowsPath(part).is_reserved() for part in target.split("/")): return False
    return True

def validate_workspace_identity(value):
    return (type(value) is dict and set(value) == {"canonical_path", "device", "inode"}
            and type(value["canonical_path"]) is str and PureWindowsPath(value["canonical_path"]).is_absolute()
            and type(value["device"]) is int and value["device"] >= 0
            and type(value["inode"]) is int and value["inode"] >= 0)

def validate_issue_payload(p):
    keys = {"task_id", "plan_revision", "plan_digest", "workspace_identity", "target", "content",
            "approval_consumption_kind", "approval_consumption_artifact_id", "policy_version", "ttl_seconds"}
    if type(p) is not dict or set(p) != keys: raise ValueError("invalid issue payload schema")
    if any(type(p[k]) is not str or not p[k] or len(p[k]) > 512 for k in ("task_id", "plan_digest", "policy_version", "approval_consumption_artifact_id")): raise ValueError("invalid issue binding")
    if type(p["plan_revision"]) is not int or p["plan_revision"] < 0: raise ValueError("invalid revision")
    if type(p["content"]) is not str or len(p["content"].encode("utf-8")) > MAX_CONTENT_BYTES: raise ValueError("invalid content")
    if type(p["ttl_seconds"]) is not int or not 1 <= p["ttl_seconds"] <= 300: raise ValueError("invalid TTL")
    if p["approval_consumption_kind"] not in ("receipt", "waiver") or not valid_target(p["target"]): raise ValueError("invalid target or approval binding")
    if not validate_workspace_identity(p["workspace_identity"]): raise ValueError("invalid workspace identity")

def validate_apply_payload(p):
    if type(p) is not dict or set(p) != {"permit", "signature", "target", "content"}: raise ValueError("invalid apply payload schema")
    if any(type(p[k]) is not str for k in p): raise ValueError("invalid apply field")
    if len(p["permit"]) > MAX_CONTENT_BYTES or len(p["signature"]) != 128 or len(p["content"].encode("utf-8")) > MAX_CONTENT_BYTES or not valid_target(p["target"]): raise ValueError("invalid apply field")

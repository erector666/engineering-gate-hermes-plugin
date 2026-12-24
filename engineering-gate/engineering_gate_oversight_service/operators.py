"""Dashboard-local operator credentials and deterministic task scopes."""
import hashlib
import json
import re


def load_registry(path):
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    if type(raw) is not dict or type(raw.get("operators")) is not list:
        raise ValueError("operator registry must contain an operators list")
    result = {}
    for row in raw["operators"]:
        if type(row) is not dict or set(row) != {"operator_id", "token_sha256", "task_scopes"}:
            raise ValueError("invalid operator entry")
        ident, digest, scopes = row["operator_id"], row["token_sha256"], row["task_scopes"]
        if type(ident) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", ident) or ident in result:
            raise ValueError("invalid or duplicate operator id")
        if type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest) or type(scopes) is not list:
            raise ValueError("invalid token hash or task scopes")
        clean = []
        for scope in scopes:
            if type(scope) is not str or not scope or len(scope) > 256 or any(ord(c) < 32 for c in scope):
                raise ValueError("invalid task scope")
            if scope == "*": clean.append(("all", ""))
            elif scope.endswith("*") and scope.count("*") == 1: clean.append(("prefix", scope[:-1]))
            elif "*" not in scope: clean.append(("exact", scope))
            else: raise ValueError("only exact ids, trailing-prefix * patterns, or * are supported")
        result[ident] = {"token_sha256": digest, "scopes": clean}
    return result


def authenticate(registry, token):
    if not isinstance(token, str): return None
    supplied = hashlib.sha256(token.encode("utf-8")).hexdigest()
    import hmac
    found = None
    for ident, row in registry.items():
        if hmac.compare_digest(supplied, row["token_sha256"]): found = ident
    return found


def allowed(registry, operator_id, task_id):
    if task_id is None: return any(kind == "all" for kind, _ in registry[operator_id]["scopes"])
    for kind, value in registry[operator_id]["scopes"]:
        if kind == "all" or (kind == "exact" and task_id == value) or (kind == "prefix" and task_id.startswith(value)):
            return True
    return False

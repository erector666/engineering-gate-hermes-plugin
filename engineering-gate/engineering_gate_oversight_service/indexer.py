"""Periodic read-only authority poller; its only persistence is dashboard-local JSON."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import uuid

from . import VIEWS
try:
    from engineering_gate_oversight.contract import CONTRACT_VERSION, MAX_LIMIT
except ImportError:
    from ..engineering_gate_oversight.contract import CONTRACT_VERSION, MAX_LIMIT
try:
    from engineering_gate_daemon.ipc import request
except ImportError:
    from ..engineering_gate_daemon.ipc import request


def fetch_view(socket_path, view, *, task_id=None, limit=MAX_LIMIT, offset=0):
    return request(socket_path, operation="oversight.read", payload={"view": view, "limit": limit, "offset": offset, **({"task_id": task_id} if task_id else {})}, request_id=uuid.uuid4().hex)


def _unwrap(response):
    if not response.get("ok"): raise RuntimeError("authority read failed")
    if "result" in response:
        return response.get("result") or {}
    return response.get("data") or {}


def collect_view(fetch, view):
    items, offset, first = [], 0, None
    while True:
        envelope = _unwrap(fetch(view, limit=MAX_LIMIT, offset=offset))
        if envelope.get("availability", {}).get("status") != "available":
            raise RuntimeError(envelope.get("availability", {}).get("reason") or "authority view unavailable")
        if envelope.get("contract_version") != CONTRACT_VERSION or envelope.get("view") != view:
            raise RuntimeError("authority contract mismatch")
        if first is None: first = envelope
        page = envelope.get("items")
        pg = envelope.get("page", {})
        if type(page) is not list or type(pg.get("total")) is not int or pg.get("offset") != offset:
            raise RuntimeError("invalid authority page")
        items.extend(page)
        if len(items) > 10000: raise RuntimeError("authority view exceeds scan bound")
        if not pg.get("has_more"): break
        offset += MAX_LIMIT
        if not page: raise RuntimeError("authority pagination made no progress")
    canonical = json.dumps(items, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {"items": items, "item_count": len(items), "as_of": first.get("as_of"), "source_contract_version": first.get("contract_version"), "source_consistency": first.get("source_consistency"), "digest": hashlib.sha256(canonical).hexdigest()}


def atomic_write(path, value):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".oversight-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, sort_keys=True, separators=(",", ":")); f.flush(); os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        try: os.unlink(temp)
        except FileNotFoundError: pass


def index_once(state_dir, authority_socket, *, fetch=fetch_view, health_fetch=None, stale_after=30):
    path = Path(state_dir) / "read-model.json"
    try: model = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError): model = {"contract_version": CONTRACT_VERSION, "views": {}}
    now = time.time(); indexed_at = now
    health_error = None
    try:
        health_call = health_fetch or (lambda sock: request(sock, operation="health", payload={}, request_id=uuid.uuid4().hex))
        health = _unwrap(health_call(authority_socket))
    except Exception as exc:
        health_error = str(exc)[:128]
    views = model.setdefault("views", {})
    for view in VIEWS:
        try:
            page = collect_view(lambda v, **kw: fetch(authority_socket, v, **kw), view)
            old = views.get(view, {})
            # Keep prior serialized item bytes when the source content is identical.
            if old.get("digest") == page["digest"]: page["items"] = old.get("items", page["items"])
            views[view] = {**page, "indexed_at": indexed_at, "availability": "available", "error": None, "last_good_as_of": page["as_of"]}
        except Exception as exc:
            old = views.get(view, {})
            views[view] = {"as_of": old.get("as_of"), "indexed_at": indexed_at, "availability": "unavailable", "item_count": old.get("item_count"), "source_contract_version": old.get("source_contract_version"), "source_consistency": old.get("source_consistency"), "error": str(exc)[:128], "last_good_as_of": old.get("last_good_as_of", old.get("as_of")), "items": old.get("items", []), "digest": old.get("digest"), "stale": True}
    model.update(contract_version=CONTRACT_VERSION, indexed_at=indexed_at, authority_health="unavailable" if health_error else "available", last_index_error=health_error, stale_after=stale_after)
    atomic_write(path, model)
    return model


def main(argv=None):
    p = argparse.ArgumentParser(); p.add_argument("--authority-socket", required=True); p.add_argument("--state-dir", required=True); p.add_argument("--interval", type=float, default=5); p.add_argument("--once", action="store_true"); p.add_argument("--stale-after", type=float, default=30); p.add_argument("--operator-registry")
    a = p.parse_args(argv)
    if a.interval <= 0 or a.stale_after <= 0: p.error("interval and stale-after must be positive")
    while True:
        index_once(a.state_dir, a.authority_socket, stale_after=a.stale_after)
        if a.once: break
        time.sleep(a.interval)

if __name__ == "__main__": main()

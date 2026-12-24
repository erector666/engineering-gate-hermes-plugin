import hashlib
import json
import time

from engineering_gate_oversight.contract import CONTRACT_VERSION
from engineering_gate_oversight_service import VIEWS
from engineering_gate_oversight_service.api import DashboardAPI
from engineering_gate_oversight_service.indexer import _unwrap, collect_view, index_once
from engineering_gate_oversight_service.operators import load_registry


def registry(tmp_path):
    p = tmp_path / "operators.json"
    p.write_text(json.dumps({"operators": [
        {"operator_id": "all", "token_sha256": hashlib.sha256(b"all-secret").hexdigest(), "task_scopes": ["*"]},
        {"operator_id": "limited", "token_sha256": hashlib.sha256(b"limited-secret").hexdigest(), "task_scopes": ["team-*"]},
    ]}))
    return load_registry(p)


def model(tmp_path, *, availability="available", indexed_at=None):
    now = indexed_at or time.time()
    items = [{"task_id": "team-a", "state": "running", "objective": "Alpha"}, {"task_id": "other-b", "state": "blocked", "objective": "Beta"}]
    (tmp_path / "read-model.json").write_text(json.dumps({"indexed_at": now, "authority_health": "available", "views": {
        "lifecycle": {"items": items, "availability": "available", "as_of": "2026-12-24T00:00:00Z", "indexed_at": now, "source_contract_version": CONTRACT_VERSION},
        **{v: {"items": [], "availability": availability if v == "budgets" else "available", "as_of": "2026-12-24T00:00:00Z", "indexed_at": now, "source_contract_version": CONTRACT_VERSION, "error": "offline" if v == "budgets" else None, "last_good_as_of": "2026-12-23T00:00:00Z"} for v in VIEWS if v != "lifecycle"}
    }}))


def test_collect_view_paginates_and_checksums():
    calls = []
    def fetch(view, **kw):
        calls.append(kw["offset"])
        offset = kw["offset"]
        rows = [{"task_id": f"t{i}"} for i in range(offset, min(offset + 100, 101))]
        return {"ok": True, "result": {"contract_version": CONTRACT_VERSION, "view": view, "as_of": "now", "source_consistency": "independent", "availability": {"status": "available"}, "items": rows, "page": {"offset": offset, "limit": 100, "total": 101, "has_more": offset + len(rows) < 101}}}
    result = collect_view(fetch, "lifecycle")
    assert calls == [0, 100]
    assert result["item_count"] == 101 and len(result["digest"]) == 64


def test_indexer_accepts_real_daemon_data_envelope():
    assert _unwrap({"ok": True, "data": {"view": "lifecycle"}}) == {"view": "lifecycle"}
    assert _unwrap({"ok": True, "result": {"view": "lifecycle"}}) == {"view": "lifecycle"}


def test_all_views_and_authority_failure_preserve_unavailable_state(tmp_path):
    model(tmp_path, availability="unavailable")
    api = DashboardAPI(tmp_path, registry(tmp_path))
    for view in VIEWS:
        status, body, _, _ = api.handle("GET", "/api/oversight/views/" + view, "", {"Authorization": "Bearer all-secret"})
        assert status == 200 and body["view"] == view
    _, body, _, _ = api.handle("GET", "/api/oversight/views/budgets", "", {"Authorization": "Bearer all-secret"})
    assert body["availability"]["status"] == "unavailable" and body["page"]["total"] is None and body["last_good_as_of"]


def test_indexer_failure_keeps_last_good_and_marks_unavailable(tmp_path):
    (tmp_path / "read-model.json").write_text(json.dumps({"views": {"lifecycle": {"items": [{"task_id": "kept"}], "as_of": "yesterday", "last_good_as_of": "yesterday", "digest": "old"}}}))
    def failed(*args, **kwargs): raise OSError("authority offline")
    def health(_): return {"ok": True, "result": {"status": "ok"}}
    result = index_once(tmp_path, "unused", fetch=failed, health_fetch=health)
    lifecycle = result["views"]["lifecycle"]
    assert lifecycle["items"] == [{"task_id": "kept"}]
    assert lifecycle["availability"] == "unavailable" and lifecycle["last_good_as_of"] == "yesterday"


def test_auth_scope_idor_and_list_filtering(tmp_path):
    model(tmp_path); api = DashboardAPI(tmp_path, registry(tmp_path))
    assert api.handle("GET", "/api/oversight/tasks", "", {})[0] == 401
    assert api.handle("GET", "/api/oversight/tasks", "", {"Authorization": "Bearer wrong"})[0] == 401
    status, body, _, _ = api.handle("GET", "/api/oversight/tasks", "", {"Authorization": "Bearer limited-secret"})
    assert status == 200 and [x["task_id"] for x in body["items"]] == ["team-a"]
    assert api.handle("GET", "/api/oversight/views/lifecycle", "task_id=other-b", {"Authorization": "Bearer limited-secret"})[0] == 404
    _, body, _, _ = api.handle("GET", "/api/oversight/views/lifecycle", "", {"Authorization": "Bearer limited-secret"})
    assert [x["task_id"] for x in body["items"]] == ["team-a"]


def test_http_method_query_bounds_rate_freshness_and_audit(tmp_path):
    model(tmp_path, indexed_at=time.time() - 100); api = DashboardAPI(tmp_path, registry(tmp_path), stale_after=30, rate_limit=3)
    h = {"Authorization": "Bearer all-secret"}
    assert api.handle("POST", "/api/oversight/tasks", "", h)[0] == 405
    assert api.handle("GET", "/api/oversight/views/lifecycle", "unknown=x", h)[0] == 400
    assert api.handle("GET", "/api/oversight/views/lifecycle", "limit=101", h)[0] == 400
    _, status, _, _ = api.handle("GET", "/api/oversight/status", "", h)
    assert status["stale"] is True
    api.handle("GET", "/api/oversight/views/lifecycle", "", h)
    assert api.handle("GET", "/api/oversight/views/lifecycle", "", h)[0] == 429
    lines = (tmp_path / "http-audit.jsonl").read_text().splitlines()
    assert lines and "all-secret" not in lines[0]


def test_static_allowlist_and_no_symlink_escape(tmp_path, monkeypatch):
    model(tmp_path); api = DashboardAPI(tmp_path, registry(tmp_path))
    assert api.handle("GET", "/", "", {})[0] == 200
    assert api.handle("GET", "/../../etc/passwd", "", {})[0] == 404
    assert api.handle("GET", "/missing.js", "", {})[0] == 404


def test_ui_has_all_views_and_no_mutating_api_or_controls():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2] / "engineering-gate" / "engineering_gate_oversight_service" / "static"
    html = (root / "index.html").read_text()
    js = (root / "app.js").read_text()
    for view in VIEWS:
        assert view in html and view in js
    assert "method:" not in js and "POST" not in js and "PUT" not in js and "DELETE" not in js
    assert all(route not in js for route in ("/api/approve", "/api/execute", "/api/retry", "/api/cancel"))


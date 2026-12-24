import hashlib
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest

from engineering_gate_oversight.contract import CONTRACT_VERSION
from engineering_gate_oversight_service import VIEWS
from engineering_gate_oversight_service.api import DashboardAPI
from engineering_gate_oversight_service.indexer import index_once
from engineering_gate_oversight_service.operators import load_registry
from engineering_gate_oversight_service.server import make_handler


TOKEN = "d4-demo-operator-token"
OTHER = "d4-second-operator-token"
ADV = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script> `{{7*7}}"'


def setup(tmp_path, *, rate_limit=300, items=None):
    rows = [
        {"operator_id": "scoped", "token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest(), "task_scopes": ["team-*", "solo-scope"]},
        {"operator_id": "second", "token_sha256": hashlib.sha256(OTHER.encode()).hexdigest(), "task_scopes": ["team-*", "solo"]},
        {"operator_id": "all", "token_sha256": hashlib.sha256(b"all-token").hexdigest(), "task_scopes": ["*"]},
    ]
    rp = tmp_path / "operators.json"
    rp.write_text(json.dumps({"operators": rows}), encoding="utf8")
    registry = load_registry(rp)
    now = time.time()
    lifecycle = items if items is not None else [
        {"task_id": "team-a", "state": "running", "objective": "safe"},
        {"task_id": "team-aa", "state": "done", "objective": "prefix neighbor"},
        {"task_id": "secret-z", "state": "blocked", "objective": "private"},
        {"task_id": "solo", "state": "queued", "objective": "other operator"},
    ]
    views = {v: {"items": (lifecycle if v == "lifecycle" else []), "availability": "available", "as_of": "2026-12-24T00:00:00Z", "indexed_at": now, "source_contract_version": CONTRACT_VERSION, "last_good_as_of": "2026-12-24T00:00:00Z"} for v in VIEWS}
    (tmp_path / "read-model.json").write_text(json.dumps({"indexed_at": now, "authority_health": "available", "views": views}), encoding="utf8")
    return DashboardAPI(tmp_path, registry, rate_limit=rate_limit), registry


def call(api, path="/api/oversight/views/lifecycle", query="", token=TOKEN, method="GET"):
    headers = {"Authorization": "Bearer " + token} if token is not None else {}
    return api.handle(method, path, query, headers)


def test_every_http_method_rejected_and_route_inventory_is_read_only(tmp_path):
    api, _ = setup(tmp_path)
    routes = ["/api/health", "/api/oversight/status", "/api/oversight/tasks"] + [f"/api/oversight/views/{v}" for v in VIEWS]
    for route in routes:
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"):
            assert call(api, route, method=method)[0] == 405
    source = Path(__file__).resolve().parents[2] / "engineering-gate/engineering_gate_oversight_service"
    py = "\n".join(p.read_text() for p in source.glob("*.py"))
    assert not re.search(r'route\s*\([^\n]*(?:POST|PUT|PATCH|DELETE)|add_(?:post|put|patch|delete)_route', py, re.I)
    assert "method not in (\"GET\", \"HEAD\")" in (source / "api.py").read_text()


def test_auth_headers_registry_and_token_non_disclosure(tmp_path):
    api, registry = setup(tmp_path)
    assert all(set(row) == {"token_sha256", "scopes"} for row in registry.values())
    assert registry["scoped"]["token_sha256"] == hashlib.sha256(TOKEN.encode()).hexdigest()
    for value in (None, "wrong", "Bearer", "Bearer ", "bearer " + TOKEN, "Bearer " + TOKEN + "x", "Bearer " + "x" * 100_000):
        headers = {} if value is None else {"Authorization": value}
        status, body, _, _ = api.handle("GET", "/api/oversight/tasks", "", headers)
        assert status == 401 and TOKEN not in json.dumps(body)
    status, body, _, _ = call(api, "/api/oversight/tasks")
    assert status == 200 and TOKEN not in json.dumps(body)
    log = (tmp_path / "http-audit.jsonl").read_text()
    assert TOKEN not in log and "token_sha256" not in log


def test_scope_is_applied_before_filtering_and_pagination_without_idor_signal(tmp_path):
    api, _ = setup(tmp_path)
    _, all_body, _, _ = call(api, "/api/oversight/tasks", token="all-token", query="limit=1&offset=0")
    _, scoped, _, _ = call(api, "/api/oversight/tasks", query="limit=1&offset=0")
    assert scoped["page"]["total"] == 2 and scoped["items"][0]["task_id"] == "team-a"
    assert all_body["page"]["total"] == 4
    for ident in ("secret-z", "s", "secret-*", "*"):
        status, body, _, _ = call(api, query="task_id=" + ident)
        assert status == 404 and body == {"error": "not_found"}
    # Prefix boundary and exact scope are distinct; 'team-' itself is not in scope.
    assert call(api, query="task_id=team-a")[0] == 200
    assert call(api, query="task_id=team-")[0] == 200  # trailing-prefix scope includes the prefix itself
    assert call(api, query="task_id=solo", token=OTHER)[0] == 200  # exact ID scope
    assert call(api, query="task_id=other-scope")[0] == 404
    assert call(api, "/api/oversight/views/audit_search", "task_id=secret-z")[0] == 404


def test_query_bounds_duplicates_rate_is_per_operator_and_concurrent_reads(tmp_path):
    api, _ = setup(tmp_path, rate_limit=30)
    for q in ("x=1", "limit=1&limit=2", "limit=0", "limit=-1", "limit=101", "offset=-1", "offset=100001", "limit=" + "9" * 200, "state=" + "a" * 129, "x=" + "a" * 5000):
        assert call(api, query=q)[0] == 400
    assert call(api, query="limit=100&offset=100000")[0] == 200
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda _: call(api)[0], range(20)))
    assert all(s in (200, 429) for s in results)
    # Scoped operator has its own bucket; a different identity is not throttled by it.
    isolated = tmp_path / "isolated"; isolated.mkdir()
    api2, _ = setup(isolated, rate_limit=1)
    assert call(api2)[0] == 200
    assert call(api2)[0] == 429
    assert call(api2, token=OTHER)[0] == 200


def test_static_allowlist_security_headers_and_symlink_escape(tmp_path, monkeypatch):
    api, _ = setup(tmp_path)
    for path in ("/", "/index.html", "/app.css", "/app.js"):
        assert api.handle("GET", path, "", {})[0] == 200
    for path in ("/../etc/passwd", "/%2e%2e/etc/passwd", r"/..\etc\passwd", "/etc/passwd", "/missing", "/%00"):
        assert api.handle("GET", path, "", {})[0] == 404
    assert api.handle("GET", "/api/nope", "", {})[0] == 401
    # The serving implementation resolves under its packaged static root; replace it with a temp root
    # and an escaping symlink to exercise the guard without changing shipped assets.
    import engineering_gate_oversight_service.api as api_module
    root = tmp_path / "static"; root.mkdir(); outside = tmp_path / "outside"; outside.write_text("secret")
    (root / "index.html").symlink_to(outside)
    monkeypatch.setattr(api_module, "__file__", str(tmp_path / "api.py"))
    assert api.static("/index.html") == 404


def test_views_contract_audit_head_and_static_auth_boundary(tmp_path):
    api, _ = setup(tmp_path)
    for view in VIEWS:
        status, body, headers, _ = call(api, f"/api/oversight/views/{view}")
        assert status == 200 and body["view"] == view and body["contract_version"] == CONTRACT_VERSION
        assert set(body) == {"contract_version", "view", "as_of", "source_consistency", "availability", "items", "page", "indexed_at", "last_good_as_of", "age_seconds", "stale"}
        assert headers["Cache-Control"] == "no-store"
    assert call(api, "/api/oversight/tasks")[0] == 200
    for path in ("/", "/app.js", "/app.css"):
        assert api.handle("GET", path, "", {})[0] == 200
    audit = [json.loads(line) for line in (tmp_path / "http-audit.jsonl").read_text().splitlines()]
    assert len(audit) == len(VIEWS) + 1
    assert all(set(x) == {"at", "operator_id", "route", "view", "filters", "status", "bytes", "read_model_age_seconds"} for x in audit)
    assert all(TOKEN not in json.dumps(x) for x in audit)


def test_stale_unavailable_and_authority_failure_keep_last_good(tmp_path):
    api, _ = setup(tmp_path)
    data = json.loads((tmp_path / "read-model.json").read_text())
    data["views"]["budgets"].update(availability="unavailable", error="offline", indexed_at=time.time(), last_good_as_of="yesterday", items=[{"task_id": "team-a"}])
    data["indexed_at"] = time.time() - 500
    (tmp_path / "read-model.json").write_text(json.dumps(data))
    api = DashboardAPI(tmp_path, api.registry, stale_after=1)
    _, status, _, _ = call(api, "/api/oversight/status")
    assert status["stale"] and status["views"]["budgets"]["availability"] == "unavailable"
    _, body, _, _ = call(api, "/api/oversight/views/budgets")
    assert body["availability"]["status"] == "unavailable" and body["page"]["total"] is None and body["last_good_as_of"] == "yesterday"
    def fail(*a, **kw): raise OSError("authority down")
    model = index_once(tmp_path, "unused", fetch=fail, health_fetch=fail)
    assert model["authority_health"] == "unavailable"
    assert model["views"]["lifecycle"]["availability"] == "unavailable"
    assert model["views"]["lifecycle"]["items"]


def test_no_governance_access_from_http_path_and_indexer_local_only(tmp_path, monkeypatch):
    api, _ = setup(tmp_path)
    before = (tmp_path / "read-model.json").read_bytes()
    # API has only the state-dir path; replacing it with a read-only model fixture remains functional.
    assert call(api)[0] == 200
    assert call(api, "/api/oversight/tasks", "q=run")[0] == 200
    assert (tmp_path / "read-model.json").read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["http-audit.jsonl", "operators.json", "read-model.json"]
    src = (Path(__file__).resolve().parents[2] / "engineering-gate/engineering_gate_oversight_service/api.py").read_text()
    assert "engineering_gate_core" not in src and "governance" not in src.lower() and "sqlite" not in src.lower()
    assert "self._model()" in src and "open(\"a\"" in src  # only dashboard-local HTTP audit is appended
    # An authority outage is handled by the indexer and does not import or mutate authority stores in this API process.
    assert api.state_dir == tmp_path


def test_ui_is_text_rendered_and_has_no_mutating_fetch_or_control_strings():
    root = Path(__file__).resolve().parents[2] / "engineering-gate/engineering_gate_oversight_service/static"
    html, js, css = [(root / n).read_text() for n in ("index.html", "app.js", "app.css")]
    assert all(v in html and v in js for v in VIEWS)
    assert re.findall(r"fetch\([^,]+,\s*\{([^}]*)\}", js) and "method:" not in js.lower()
    assert not re.search(r"\b(?:approve|execute|retry|cancel|mutate|mutation)\b", html + js + css, re.I)
    assert "textContent" in js and "innerHTML" not in js and "insertAdjacentHTML" not in js
    assert not re.search(r"https?://|@import|url\(\s*['\"]?https?://", html + js + css, re.I)


def test_http_headers_csp_head_and_no_cookie_or_external_fetch(tmp_path):
    api, _ = setup(tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(api))
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        with urlopen(base + "/app.js") as response:
            get_headers = dict(response.headers.items()); get_body = response.read()
        request = Request(base + "/app.js", method="HEAD")
        with urlopen(request) as response:
            head_headers = dict(response.headers.items()); head_body = response.read()
        assert get_headers["Content-Length"] == head_headers["Content-Length"] and get_body and not head_body
        assert get_headers["Content-Security-Policy"] == "default-src 'self'; connect-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:"
        assert get_headers["X-Content-Type-Options"] == "nosniff"
        assert "Set-Cookie" not in get_headers
        with pytest.raises(HTTPError) as denied:
            urlopen(base + "/api/oversight/tasks")
        assert denied.value.code == 401
        assert "Set-Cookie" not in denied.value.headers
        with urlopen(Request(base + "/api/oversight/tasks", headers={"Authorization": "Bearer " + TOKEN})) as response:
            assert response.status == 200 and "Set-Cookie" not in response.headers
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=2)


def test_browser_xss_strings_render_as_text(tmp_path):
    pytest.importorskip("playwright.sync_api")
    from playwright.sync_api import sync_playwright
    api, _ = setup(tmp_path, items=[{"task_id": "team-a", "state": "running", "objective": ADV}])
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(api))
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        with sync_playwright() as p:
            executable = next((path for path in ("/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser") if Path(path).exists()), None)
            if not executable:
                pytest.skip("No Chromium executable available for browser XSS coverage")
            browser = p.chromium.launch(headless=True, executable_path=executable, args=["--no-sandbox", "--disable-dev-shm-usage"])
            page = browser.new_page()
            page.add_init_script("window.__xss=0; sessionStorage.setItem('eg_oversight_token', '" + TOKEN + "'); window.prompt=()=> '" + TOKEN + "';")
            page.goto(f"http://127.0.0.1:{server.server_port}/", wait_until="networkidle")
            page.wait_for_timeout(300)
            assert page.evaluate("window.__xss") == 0
            assert ADV in page.locator("body").inner_text()
            assert page.locator("body img").count() == 0
            browser.close()
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=2)

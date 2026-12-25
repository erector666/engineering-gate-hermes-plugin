"""GET-only local read-model API with operator scopes and local access audit."""
import json
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import parse_qs

try:
    from engineering_gate_oversight.contract import FILTERS, MAX_LIMIT, MAX_OFFSET
except ImportError:
    from ..engineering_gate_oversight.contract import FILTERS, MAX_LIMIT, MAX_OFFSET
from . import VIEWS
from .operators import allowed, authenticate


class DashboardAPI:
    def __init__(self, state_dir, registry, *, stale_after=30, rate_limit=300, window=60):
        self.state_dir = Path(state_dir); self.registry = registry; self.stale_after = stale_after
        self.rate_limit = rate_limit; self.window = window; self.hits = defaultdict(deque); self.lock = threading.Lock()
        self.audit_path = self.state_dir / "http-audit.jsonl"

    def _model(self):
        try: return json.loads((self.state_dir / "read-model.json").read_text(encoding="utf-8"))
        except (OSError, ValueError): return {"views": {}, "last_index_error": "read model unavailable"}

    def _audit(self, operator, route, view, filters, status, size, age):
        row = {"at": time.time(), "operator_id": operator, "route": route, "view": view, "filters": filters, "status": status, "bytes": size, "read_model_age_seconds": age}
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            with self.audit_path.open("a", encoding="utf-8") as f: f.write(json.dumps(row, sort_keys=True) + "\n")
        except OSError: pass

    def _rate(self, op, now):
        with self.lock:
            q = self.hits[op]
            while q and q[0] < now - self.window: q.popleft()
            if len(q) >= self.rate_limit: return False
            q.append(now); return True

    def handle(self, method, path, query, headers):
        if method not in ("GET", "HEAD"): return 405, {"error": "method_not_allowed"}, {"Allow": "GET, HEAD"}, None
        if len(query) > 4096: return 400, {"error": "query_too_large"}, {}, None
        if path.startswith("/api/"):
            token = headers.get("Authorization", "")
            token = token[7:] if token.startswith("Bearer ") else ""
            operator = authenticate(self.registry, token)
            if not operator: return 401, {"error": "authentication_required"}, {"WWW-Authenticate": "Bearer"}, None
            now = time.time()
            if not self._rate(operator, now): return 429, {"error": "rate_limited"}, {"Retry-After": "1"}, operator
            model = self._model(); age = max(0, now - model.get("indexed_at", now)) if model.get("indexed_at") else None
            params = parse_qs(query, keep_blank_values=True, strict_parsing=False)
            if path == "/api/health": body = {"status": "ok"}; view = None
            elif path == "/api/oversight/status":
                body = {"authority_health": model.get("authority_health", "unknown"), "indexed_at": model.get("indexed_at"), "last_index_error": model.get("last_index_error"), "age_seconds": age, "stale": age is None or age > self.stale_after, "views": {k: self._fresh(v, now) for k, v in model.get("views", {}).items()}}; view = None
            elif path.startswith("/api/oversight/views/"):
                view = path.rsplit("/", 1)[-1]
                if view not in VIEWS: return 404, {"error": "not_found"}, {}, operator
                if set(params) - {"task_id", "limit", "offset", *FILTERS[view]}: return 400, {"error": "unknown_query"}, {}, operator
                if any(len(v) != 1 for v in params.values()): return 400, {"error": "duplicate_query"}, {}, operator
                try:
                    limit = int(params.get("limit", ["50"])[0]); offset = int(params.get("offset", ["0"])[0])
                    if not 1 <= limit <= MAX_LIMIT or not 0 <= offset <= MAX_OFFSET: raise ValueError
                except ValueError: return 400, {"error": "invalid_pagination"}, {}, operator
                task_id = params.get("task_id", [None])[0]
                if task_id is not None and not allowed(self.registry, operator, task_id): return 404, {"error": "not_found"}, {}, operator
                filters = {k: v[0] for k, v in params.items() if k in FILTERS[view]}
                if any(not v or len(v) > 128 or any(ord(c) < 32 for c in v) for v in filters.values()): return 400, {"error": "invalid_filter"}, {}, operator
                record = model.get("views", {}).get(view)
                if not record: body = {"view": view, "availability": "unavailable", "items": [], "page": {"limit": limit, "offset": offset, "total": None, "returned": 0, "has_more": None}, "error": "not indexed", "indexed_at": None, "as_of": None, "age_seconds": None, "stale": True}
                else:
                    items = record.get("items", [])
                    # Scope applies before all client filtering/pagination.
                    items = [x for x in items if allowed(self.registry, operator, x.get("task_id"))]
                    if task_id: items = [x for x in items if x.get("task_id") == task_id]
                    keymap = {"event": "event_type"}
                    for k, val in filters.items():
                        field = keymap.get(k, k)
                        if k == "since": items = [x for x in items if str(x.get("at", "")) >= val]
                        elif k == "until": items = [x for x in items if str(x.get("at", "")) <= val]
                        elif field in items[0] if items else False: items = [x for x in items if str(x.get(field, "")) == val]
                    total = len(items); page = items[offset:offset + limit]
                    age_view = max(0, now - record.get("indexed_at", now))
                    body = {"contract_version": record.get("source_contract_version"), "view": view, "as_of": record.get("as_of"), "source_consistency": record.get("source_consistency"), "availability": {"status": record.get("availability", "unavailable"), "reason": record.get("error")}, "items": page, "page": {"limit": limit, "offset": offset, "total": total if record.get("availability") == "available" else None, "returned": len(page), "has_more": offset + len(page) < total if record.get("availability") == "available" else None}, "indexed_at": record.get("indexed_at"), "last_good_as_of": record.get("last_good_as_of"), "age_seconds": age_view, "stale": record.get("availability") != "available" or age_view > self.stale_after}
                body_filters = {"task_id": task_id, **filters}
            elif path == "/api/oversight/tasks":
                if set(params) - {"limit", "offset", "q"}: return 400, {"error": "unknown_query"}, {}, operator
                try:
                    limit = int(params.get("limit", ["50"])[0]); offset = int(params.get("offset", ["0"])[0])
                    if not 1 <= limit <= MAX_LIMIT or not 0 <= offset <= MAX_OFFSET: raise ValueError
                except ValueError: return 400, {"error": "invalid_pagination"}, {}, operator
                tasks = model.get("views", {}).get("lifecycle", {}).get("items", [])
                tasks = [x for x in tasks if allowed(self.registry, operator, x.get("task_id"))]
                q = params.get("q", [""])[0].lower()
                if len(q) > 128: return 400, {"error": "invalid_query"}, {}, operator
                if q: tasks = [x for x in tasks if q in str(x.get("task_id", "")).lower() or q in str(x.get("objective", "")).lower()]
                total = len(tasks); page = tasks[offset:offset + limit]
                body = {"items": page, "page": {"limit": limit, "offset": offset, "total": total, "returned": len(page), "has_more": offset + len(page) < total}, "indexed_at": model.get("views", {}).get("lifecycle", {}).get("indexed_at"), "age_seconds": age, "stale": age is None or age > self.stale_after}; view = "lifecycle"; body_filters = {"q": q}
            else: return 404, {"error": "not_found"}, {}, operator
            raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
            if len(raw) > 1_000_000: return 413, {"error": "response_too_large"}, {}, operator
            self._audit(operator, path, view, locals().get("body_filters", {}), 200, len(raw), age)
            return 200, body, {"Cache-Control": "no-store"}, operator
        return self.static(path), None, {}, None

    def _fresh(self, record, now):
        age = max(0, now - record.get("indexed_at", now)) if record.get("indexed_at") else None
        return {"availability": record.get("availability", "unavailable"), "as_of": record.get("as_of"), "indexed_at": record.get("indexed_at"), "age_seconds": age, "stale": record.get("availability") != "available" or age is None or age > self.stale_after, "error": record.get("error")}

    @staticmethod
    def static(path):
        if path in ("", "/"): name = "index.html"
        else: name = path.lstrip("/")
        if name not in {"index.html", "app.css", "app.js"}: return 404
        root = Path(__file__).parent / "static"; target = root / name
        if target.is_symlink() or not target.resolve().is_relative_to(root.resolve()): return 404
        return 200

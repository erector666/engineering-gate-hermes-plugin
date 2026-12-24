# Dashboard D2: local oversight service

D2 adds a dashboard-local JSON read model and a loopback GET/HEAD HTTP service. The indexer is the only component that contacts the authority. It calls daemon IPC `health` and `oversight.read` for each of the eight D0 views, paginates in bounded pages, and persists sanitized authority envelopes locally with atomic replacement and per-view content digests. It does not open governance stores or import the D1 projection.

Each view records `as_of`, `indexed_at`, availability, item count, source contract version, source consistency, digest, error, and `last_good_as_of`. An outage retains the last good items but marks the view unavailable and stale. Consumers must respect availability; `total` is null in unavailable API envelopes. Reads across authority stores retain D0's independent-read consistency limitation.

## Operators and scopes

The registry contains operator IDs, SHA-256 token hashes, and task scopes. Scopes are exact IDs, a literal prefix ending in `*`, or `*` for all tasks. A supplied task ID outside scope returns 404; list and view data are filtered server-side. Browser credentials are dashboard credentials only and cannot authorize daemon operations.

Generate a token and hash it without placing plaintext in the registry:

```sh
TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' "$TOKEN"
```

Write the resulting digest to `token_sha256` in a registry such as:

```json
{"operators":[{"operator_id":"operator-1","token_sha256":"<64 lowercase hex characters>","task_scopes":["task-123","team-prefix*"]}]}
```

Give the plaintext token to the operator through a separate secure channel. The browser stores it in session storage and sends it as a Bearer token. This is a single-host scope model, not a tenant model.

## Alpha run

Use a dedicated dashboard-local state directory. Run the indexer and server as separate local processes. The authority socket must already grant the caller the daemon's read-only `oversight` role.

```sh
PYTHONPATH=engineering-gate:packaging python -m engineering_gate_oversight_service.indexer \
  --authority-socket /run/engineering-gate/daemon.sock --state-dir /var/lib/eg-dashboard \
  --interval 3 --stale-after 30
PYTHONPATH=engineering-gate:packaging python -m engineering_gate_oversight_service.server \
  --state-dir /var/lib/eg-dashboard --operator-registry /etc/eg-dashboard/operators.json \
  --host 127.0.0.1 --port 8765 --stale-after 30
```

The HTTP request path reads only the local JSON model. HTTP methods other than GET and HEAD are rejected. Query names, filters, pagination, local response size, and per-operator request rates are bounded. Successful API reads append a token-free event to the dashboard-local `http-audit.jsonl`; audit write failures do not affect the authority. Static resources are restricted to the three bundled files and have no external network dependencies.

## Limits

This alpha is loopback-only, single-host, and does not implement tenants, TLS, distributed rate limiting, or an operator administration UI. Protect the local state directory and registry with OS permissions. Blocked-operation coverage remains persisted-only per D0. Indexing is a polling snapshot across independently read stores, not a globally atomic snapshot. Dashboard state is disposable and rebuildable from the authority.

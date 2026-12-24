# Dashboard D4 security and conformance

Run from the repository root:

```sh
PYTHONPATH=engineering-gate:packaging pytest -q tests/oversight_d4
PYTHONPATH=engineering-gate:packaging pytest -q tests/oversight tests/oversight_service
```

Save the raw output with the review evidence when preparing a candidate. The
suite exercises the local API and HTTP server; it does not establish operating
system permission isolation for a deployed service.

| Threat / invariant | Control present in D2/D3 | D4 check |
|---|---|---|
| HTTP mutation or accidental authority action | API admits GET/HEAD only; UI fetch uses GET defaults and renders controls for viewing/filtering | All routes reject POST/PUT/PATCH/DELETE/OPTIONS/TRACE; route source inventory and UI static checks |
| Session disclosure or governance credential confusion | SHA-256 token registry; dashboard identity is operator ID; separate approval/permit authority | Missing, malformed and wrong bearer values; hash-only registry; token absent from result/audit; UI has no approval, permit or mutation control |
| IDOR and task enumeration | Operator scopes applied to task list and each view before filters/pagination | Prefix, wildcard/all and out-of-scope cases; explicit-ID 404; scoped totals and page data |
| Query/resource abuse | Query size, filter lengths, page limits/offsets, per-operator rate bucket, bounded response | Invalid/duplicate/oversized parameters, caps, independent operator buckets and concurrent API GETs |
| Static path escape | Three-file allowlist plus resolved-path and symlink check | Traversal spellings, missing file, allowlist, and temporary symlink escape |
| Misleading freshness or authority outage | Indexer marks failed view unavailable and retains last-good records; API carries freshness fields | Unavailable totals remain null; last-good retained; stale and authority-outage transitions |
| Secret or raw-content projection | Daemon-side projection uses explicit view field tuples and bounded sanitizers; HTTP API serves indexed JSON records | Check projection contract/schema and response shapes; HTTP test confirms only indexed read model is opened. Arbitrary manually edited read-model JSON is not re-sanitized by D4 or the API. |
| XSS / content injection | UI builds elements and assigns untrusted values with `textContent`; CSP disallows inline scripts and external connections | Static DOM sink check plus Playwright browser test when a usable Chromium binary is available |
| Audit integrity | Successful API reads append operator/route/filter/status/size metadata; token is not recorded | One token-free audit row for every successful view read; no row for auth failure or static asset |
| Governance isolation | HTTP API reads dashboard-local `read-model.json`; indexer is a separate read client | Source regression and failed-authority indexer scenario; this is not a substitute for deployment-level read-only OS/DB permissions |

## Contract notes and known test limits

The API exposes eight views: lifecycle, approvals, reviewer decisions,
execution evidence, verification results, budgets, blocked operations, and
audit search. View envelopes use `oversight-read-contract-v1`; D4 checks exact
keys for these view responses. The task-list and status endpoints have their
own envelopes. HEAD is dispatched through the same API path as GET and the
server suppresses the body; the unit suite checks this implementation path,
while an HTTP integration check may be added if deployment changes the handler.

The current static route allowlist is enforced inside `DashboardAPI.static`.
Security headers are added by `server.py` when serving static files. D4 checks
their implementation by source and the local HTTP path, but does not claim a
browser isolation test for CSP. The browser test uses the available headless Chromium/Chrome binary and runs `<img onerror>`, `<script>`, attribute-breakout and template strings through the local HTTP server, asserting no script execution and text-only rendering. If no usable Chromium binary is available, the test skips with an explicit reason. CSP and header checks still run through the local HTTP integration test.

The projection contract provides allowlisted output fields and bounded text,
but this D4 suite does not inject adversarial raw values into each governance
SQLite source and run every projection builder. Add those fixtures alongside
the corresponding projection-store test harness when one is available. Do not
interpret this plan as proof that an arbitrary read-model file is safe: the
HTTP API trusts that the indexer produced it.

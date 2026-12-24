# Proposal: read-only human oversight dashboard for Engineering Gate

Status: proposal only — not implemented, not approved for implementation.
Independent of the Windows proposal. Scope: a read-only human oversight surface
for task lifecycle, approvals, reviewer decisions, execution evidence,
verification results, budgets and blocked operations.

## 1. Goals and non-goals

### Goals

- Give a human operator one read-only view of authoritative Gate state and
  evidence across tasks.
- Expose lifecycle transitions, approvals/receipts/waivers, review verdicts and
  evidence status, execution permits/writes, verification results, budgets and
  blocked operations.
- Keep the dashboard outside the authorization path: viewing, loading,
  filtering or exporting a page never authorizes, approves, retries, cancels
  or mutates anything.
- Minimize data: no secrets, no credentials, no raw workspace files, no
  private keys, no unrestricted evidence blobs.
- Preserve governance core and daemon trust boundaries; dashboard failure
  cannot block or alter governance.

### Non-goals

- Approval/decision controls, mutation controls, retry/cancel controls, task
  creation, policy editing or user administration.
- A replacement for the authenticated approval CLI or daemon audit.
- Windows-specific implementation (independent proposal).
- Production deployment or public internet exposure in this proposal.

## 2. Architecture

```text
Authoritative Gate daemon / audit stores
        |  read-only query contract
        |  (authenticated read-only projection; no mutation operations)
        v
Read-only projection indexer / gateway (separate OS identity)
        |  immutable sanitized event + task/evidence projections
        v
Dashboard backend (GET-only HTTP API; separate service identity)
        |
        | localhost / operator-authenticated session
        v
Human browser (read-only UI)
```

### Data sources and projection

- The daemon remains the sole owner of lifecycle state, policy, approvals,
  permits, review evidence, verification evidence and operational telemetry.
- Add a **read-only query contract** at the daemon boundary (or consume an
  existing read-only replica if one is available). It must expose bounded,
  structured records, not arbitrary SQL or arbitrary file access.
- A separate indexer reads only that contract and writes a dashboard-local
  read model. The dashboard never opens the governance SQLite files or daemon
  keys directly.
- Every projection item carries its authoritative identifiers and hashes:
  task ID, plan revision/digest, event/audit ID, receipt/waiver ID, permit ID,
  review ID/payload digest, execution/observation digest, evidence digest.
- Projection records are append-only/immutable for audit; rebuildable from the
  authority. Derived counts must state their as-of timestamp and source.

### Required views

1. **Task lifecycle:** objective, requester/subject, current state, revision,
   plan digest, state-transition timeline, handoff summary/evidence refs.
2. **Approvals:** approval request, exact plan digest/revision, policy version,
   risk, approver decision and receipt/waiver status (approved/denied/expired/
   consumed), never receipt secrets.
3. **Reviewer decisions:** plan/result review milestone, reviewer identity,
   signed evidence status (verified/invalid/missing), verdict and bounded
   findings, cache hit/miss and evidence digest.
4. **Execution evidence:** planned target, permit reservation/consumption/
   uncertain status, artifact digest, audit outcome, worker identity/result
   class; no file content.
5. **Verification results:** acceptance criterion, command identity/argv
   (redacted if needed), exit/timeout/output-cap/skip status, observed output
   summary/digests, manifest/snapshot digest, accepted/rejected reason.
6. **Budgets:** risk budget, wall-clock/model/token/cost consumption,
   reservation vs reconciled usage, measurement classification, overrun events,
   suspension/escalation state.
7. **Blocked operations:** denied/malformed/unauthorized action, reason code,
   actor/task binding, timestamp, no secret payloads.
8. **Audit search:** bounded filters by task, state, actor, risk, outcome,
   date; pagination with explicit totals.

## 3. Trust boundaries

| Component | Trust | Access | Never allowed |
|---|---|---|---|
| Human viewer | Untrusted reader | Read-only authorized views | Approve, execute, mutate, change policy |
| Browser session | Untrusted | GET-only dashboard assets/API | CSRF/action endpoints, writing state |
| Dashboard backend | Presentation service | Read dashboard-local projections; bind operator identity | Governance state writes, daemon keys, approval/permit creation |
| Projection indexer | Untrusted-to-governance reader | Bounded read-only query contract | Arbitrary SQL/file reads, writing authority stores |
| Gate daemon | Governance authority | Owns all authority and evidence | Trust dashboard input or page views as authorization |
| Evidence/sanitizer | Security boundary | Redact and minimize fields; enforce schemas | Serve secrets/raw files/private keys |

Security invariants:

- No HTTP method other than safe GET/HEAD for read views; no POST/PUT/PATCH/
  DELETE or GraphQL mutation path. Static asset serving is bounded.
- Dashboard/backend/projection identities have no write permission on
  governance data directories, keys, approval/permit databases or worker
  sockets.
- Operator authentication is independent of governance approval identity; a
  dashboard session is never an approval receipt or permit.
- Redaction happens server-side before storage/projection and again before
  response; denylist/allowlist schema is fail-closed on unknown fields.
- Cross-task isolation: query authorization enforces task/tenant scope;
  dashboard cannot enumerate beyond the operator's authorized scope.
- No raw workspace file reads, repository clones or arbitrary path tools.
- Evidence shown as verified is verified from daemon-provided cryptographic
  status, not from editable dashboard rows.

## 4. Implementation phases

### D0 — Read-only contract and threat model

- Define bounded read-only query schemas and event projections for the seven
  required views; define redaction rules and size/page limits.
- Threat model: XSS, SSRF, session theft, IDOR/cross-task access, data
  exfiltration, denial of service, misleading stale data, replay of page view
  as authority.
- Acceptance: schema review, no mutation operation in contract; redaction
  fixtures prove secrets/keys/raw file content cannot enter projections.

### D1 — Authority-side read projection

- Implement/provide the read-only projection interface at the daemon boundary
  or a read-only replica; include explicit snapshot/as-of metadata and stable
  IDs. Do not add mutation authority to it.
- Acceptance: projection matches authoritative records for every view;
  malformed/unknown evidence is shown as unavailable, not hidden or
  approximated; read projection cannot mutate or block governance.

### D2 — Projection indexer and GET-only backend

- Separate identity, read-only DB/queue access, incremental indexing with
  checksums, identity-aware scope filtering, GET/HEAD-only API, bounded
  pagination/rate limits and audit of dashboard reads.
- Acceptance: static/API audit proves no write path; database permissions
  prove no governance write; IDOR/cross-task tests denied; dashboard/backend
  outage leaves governance unaffected.

### D3 — Read-only UI

- Task list/detail, lifecycle timeline, approvals, reviewer decisions,
  execution evidence, verification results, budgets, blocked operations,
  filters and explicit stale/no-data states.
- Acceptance: accessibility and responsive rendering; empty/unknown/error
  states explicit; no action buttons that imply approval/mutation; values match
  raw projection fixtures; XSS/content-security tests pass.

### D4 — Conformance and security verification

- Run functional, regression, API/component integration and adversarial tests:
  read-only enforcement, cross-task isolation, redaction, XSS, SSRF,
  pagination/DoS, session handling, stale authority projection, audit trail.
- Acceptance: all required suites pass with raw evidence; no mutation or
  secret leak; independent review accepts before any internal deployment.

### D5 — Internal alpha packaging (only after acceptance)

- Local operator deployment packaging, health/diagnose, backup/rebuild of
  projections, version compatibility. No production/public exposure by default.

## 5. Acceptance criteria

- Dashboard exposes all seven requested domains from authoritative, traceable
  data; every displayed value has an authority ID/hash or explicit unavailable
  marker.
- **Read-only proof:** API/route inventory contains no mutation capability;
  OS/DB permissions deny governance writes; dashboard credentials cannot
  sign/consume approvals or create permits; page view never changes task state.
- Secrets/credentials/raw workspace files never appear in projections, logs,
  API responses or UI; redaction tests cover `.env`, key, secret/credential
  paths and high-entropy fields.
- Cross-task access tests fail closed; operator scope is enforced server-side.
- Stale/partial projection is visibly marked with as-of time; missing data is
  not rendered as zero or success.
- Blocked operations, failed verification, reviewer invalid evidence and
  budget overruns are explicitly visible; no false approval/verification
  status from UI state.
- Full regression, adversarial security, component/API integration and
  accessibility checks pass on the exact candidate revision; independent
  review and explicit approval precede any implementation/deployment.

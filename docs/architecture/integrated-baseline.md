# Integrated Engineering Gate baseline architecture

This baseline consolidates the governed core, Linux alpha packaging, the
read-only oversight dashboard and native Windows W0-W2 development proof into
one installable/testable branch (`integrated-baseline`). It is not a production
release and does not merge to `master`.

## Components

### Governance core (portable, harness-agnostic)

- Lifecycle state machine, policy, approvals/receipts/waivers, signed execution
  permits, execution worker, immutable verification snapshots, restricted
  verifier worker, review producers/evidence, budgets/operations safeguards,
  remote boundaries and audit.
- Harness adapters declare capabilities through a common boundary; the daemon
  remains the sole authority for lifecycle, approvals, permits and evidence.
- Supported harness profiles in this baseline: Hermes 1.0.3 and Claude Code
  2.1.143. Unsupported capability surfaces fail closed.

### Linux deployment and packaging

- Packaging installer with manifests, upgrade/rollback pointer handling,
  health/diagnose, protected state/key paths and service units.
- Systemd daemon/worker/verifier/reviewer identities with bounded filesystem
  write paths; verifier uses `ProtectSystem=strict` and `NoNewPrivileges=true`.
- Bounded startup readiness and documented startup-under-load investigation.

### Dashboard D0-D4 (optional, read-only)

- D0 contract: allowlisted, bounded eight-view projection.
- D1 authority: `oversight.read` limited to the oversight UID role; no
  governance write path.
- D2 service: separate indexer and loopback GET/HEAD-only dashboard backend;
  hashed operator tokens, server-side task scopes, query/rate limits and
  token-free access audit.
- D3 UI: offline static assets, explicit stale/unavailable states, freshness
  and hierarchy summary cards, no approval/mutation controls.
- D4 security/conformance tests are part of the supported suite.
- Closing/stopping the dashboard indexer/server does not affect daemon,
  worker or governed task execution.

### Native Windows W0-W2 proof (development scope)

- W0 capability contract and native platform proof.
- W1 authority/worker named-pipe protocol with kernel-token identity and
  mutual Ed25519 challenge/dispatch authentication.
- W2 local execution worker with atomic one-shot writes, replay ledger,
  provenance/ACL separation and explicit malformed-frame rejection.
- Elevated SCM proof runs on a disposable GitHub Windows runner; proof
  evidence records service identity, mutual auth, workspace/state ACL denial,
  permit enforcement, replay prevention, cleanup and no host-agent mutation.
- W3-W6 are not part of this baseline; they remain separate development work
  and must build from this baseline.

## Trust boundaries

- Builder/agent: untrusted; read-only protected workspace; submits tasks/plans
  only through declared adapter operations.
- Authority daemon/service: trusted governance authority; owns state, approvals,
  permits, verification and audit.
- Execution worker: dedicated identity; exact permit-bound write only.
- Verification worker: restricted identity; immutable snapshot read-only,
  bounded jobs and evidence only.
- Dashboard: optional untrusted reader; separate operator credentials; never
  an approval/permit identity and never in the mutation path.
- Human approval: authenticated harness-native channel or daemon approval CLI;
  the harness itself is never the approval authority.

## Product interaction direction (preserved for subsequent development)

Human intervention must surface inside the user's existing harness wherever
securely supported. Hermes, Claude Code, Codex, OpenCode and future harnesses
must use a common interaction contract through thin adapters. The harness must
never become the approval authority. This remains an architecture proposal and
is not implemented as part of this consolidation; integration points are:

1. adapter capability manifest (approval prompt/escalation/cancellation);
2. daemon IPC approval request/receipt/consumption contract;
3. harness-native operator UX surfaces mapped to the same exact revision/digest;
4. authenticated human identity and audit binding;
5. fail-closed fallback to the existing approval CLI where a harness cannot
   securely surface intervention.

# Proposal: native Windows support for Engineering Gate

Status: proposal only — not implemented, not approved for implementation.
Scope: integrate existing Windows agents with Engineering Gate without replacing
their harness, memory, skills, or configuration, while preserving the Phase 0–9
governance core and adding a native Windows OS-enforcement backend.

## 1. Goals and non-goals

### Goals

- Keep the harness-agnostic governance core, lifecycle, policy, approval,
  permits, review evidence and verification semantics unchanged.
- Run a Windows-native Gate authority service and native enforcement workers
  under dedicated Windows identities.
- Attach to existing Windows agents through thin adapters that do not replace
  or fork their runtime, memory store, skills or configuration.
- Enforce mutations with native Windows controls: service isolation, NTFS
  ACLs, Windows named pipes, restricted tokens/AppContainer, Job Objects and
  Windows Firewall/WFP controls.
- Fail closed where a required Windows capability is unavailable or
  unverifiable.

### Non-goals

- Rewriting or replacing Hermes, Claude Code, Codex, or any existing Windows
  agent runtime.
- Moving agent memory, skills, profiles or configuration into Gate.
- Implementing the dashboard, cloud/remote connectors, or production rollout.
- Claiming parity with Linux namespaces by configuration alone.

## 2. Architecture

```text
Existing Windows agent (unchanged harness/memory/skills/config)
        |
        | thin tool/action adapter (plugin, MCP bridge or supported hook)
        v
Gate Windows authority service (dedicated service SID)
  - lifecycle, policy, approvals, permits, review and verification authority
  - protected state under ProgramData ACL
  - versioned local IPC endpoint (named pipe)
        |
        +--> Reviewer provider service (separate identity; optional provider)
        +--> Execution worker service (dedicated low-privilege identity)
        +--> Verification worker service (dedicated restricted identity)
```

### Integration with existing agents

- The adapter is installed alongside the existing agent and registers at the
  agent's supported tool boundary; it does not replace the agent binary,
  profile, session store, memory store, skills directory or configuration.
- Adapter declarations are versioned capability manifests (mutation surface,
  approval channel, escalation/cancellation capability, read-only observation).
- Unsupported tool shapes, shell escape, native write/delete/rename surfaces,
  unknown MCP tools and remote operations are denied by the adapter and again
  by the daemon and OS boundary.
- The adapter may expose a read-only `Read` path only within an explicit
  workspace root; credential paths remain denied before OS access.
- Existing agent configuration remains byte-for-byte unchanged unless the
  operator explicitly installs/enables the adapter; installation and removal
  are auditable and reversible.

### Windows authority service

- A Windows service runs under a dedicated service identity (prefer a virtual
  service account or gMSA) with a protected data directory and explicit SID
  ACLs.
- The daemon owns state, policy, approvals, permits, reviewer verification,
  budgets and audit; adapters and workers cannot write governance state.
- Local IPC uses a named pipe with explicit DACL, `PIPE_REJECT_REMOTE_CLIENTS`,
  bounded framing and versioned request/response envelopes. Caller identity is
  obtained from the Windows kernel (pipe client PID/token SID verification),
  never from request JSON.
- Core domain objects and crypto payloads remain portable; Windows-specific
  code lives in service, identity, IPC and worker backends.

### Native OS enforcement backend

The backend is selected at provisioning and verified at runtime; missing
capability fails closed.

- **Builder boundary:** builder/agent SID has read-only access to the protected
  workspace (or no write ACL on protected targets); direct writes are denied
  even when the adapter is disabled.
- **Execution worker:** dedicated Windows service identity with write access
  limited to the governed workspace and a one-shot permit. It applies an
  atomic exact write and refuses replay, stale bindings, wrong target or
  ambiguous outcome.
- **Verification worker:** dedicated restricted identity; runs inside a
  restricted token or AppContainer without network capability, under a Job
  Object with memory, process-count, CPU-time and file/disk limits; reads an
  immutable ACL-protected snapshot and writes only disposable scratch output.
- **Firewall/WFP:** verification and builder processes receive explicit network
  profiles (verification deny-by-default) and no ambient remote credentials.
- **Snapshots:** protected copy under service-owned ACL, read-only for workers,
  SHA-256 tree digest checked before/after execution; later changes invalidate
  verification/release eligibility.
- **Credentials:** service credentials remain under service/worker identities
  protected by OS ACL and Windows Credential Manager/DPAPI where applicable;
  builder cannot read daemon keys, reviewer keys, approvals or remote secrets.

## 3. Trust boundaries

| Principal | Trust | Allowed | Denied |
|---|---|---|---|
| Human approver | Trusted only through authenticated Windows user/CLI channel | Approve exact plan revision, assign trusted task ownership | Agent impersonation, implicit approval |
| Existing Windows agent | Untrusted | Propose tasks/plans, request approvals, invoke declared write tool, read scoped workspace | Governance state/keys, direct protected writes, unlisted tools/remote ops |
| Thin adapter | Untrusted bridge | Normalize declared tool calls and forward IPC | Lifecycle, policy, approvals, permits, verification, budgets, credentials |
| Gate Windows service | Trusted governance authority | Own state, policy, approvals, review evidence, audit, worker dispatch | Execute untrusted project code or hold reviewer private keys |
| Reviewer provider | External policy-controlled service | Return signed bounded verdicts from immutable snapshots | Mutate workspace, read governance state/credentials |
| Execution worker | Scoped worker | Apply exact authorized write under fresh permit | Read/write governance state, widen targets, run arbitrary code |
| Verification worker | Restricted untrusted-code executor | Read snapshot, run approved command, return bounded evidence | Write workspace/snapshot, network by default, access governance credentials |

Key boundaries: the Windows named pipe is the only adapter-to-authority path;
the authority never trusts adapter assertions of identity or risk; the OS
boundary remains effective with adapter disabled or bypassed.

## 4. Implementation phases

### W0 — Contract and platform proof (no live enforcement claim)

- Freeze portable core interfaces and add Windows backend capability contract.
- Build disposable proof of named-pipe SID validation, service ACLs, NTFS
  read-only workspace, restricted token/AppContainer startup and Job Object
  limits.
- Acceptance: contract tests prove fail-closed selection; no production host
  mutation; known unsupported primitives are reported, not silently downgraded.

### W1 — Windows authority service and trusted IPC

- Implement Windows service lifecycle, dedicated identity provisioning,
  protected state/snapshot ACLs, versioned named-pipe protocol and Windows
  peer identity validation.
- Acceptance: unauthorized SID/process denied; remote pipe clients denied;
  malformed/replayed frames denied; daemon state and keys inaccessible to
  builder and worker identities; core conformance suite passes unchanged.

### W2 — Native local execution worker

- Implement exact atomic write worker under separate identity with one-shot
  permit verification, ACL-scoped workspace write, path/symlink/reparse-point
  rejection, crash-uncertain outcome handling and replay ledger.
- Acceptance: adapter bypass cannot write protected workspace; wrong target,
  stale permit, replay, duplicate request, symlink/reparse escape and
  ambiguous crash outcomes fail closed; no governance read access.

### W3 — Native verification worker and restrictions

- Implement restricted token/AppContainer verification, immutable snapshot,
  Job Object resource limits, network denial, output caps, timeout/cancellation
  and evidence binding to snapshot digest.
- Acceptance: tests prove no network, no workspace writes, no credential reads,
  resource exhaustion bounded, tampered snapshot/test denied, failed/timeout
  evidence never reported as pass.

### W4 — Existing Windows agent adapters

- Integrate one existing Windows agent first without replacing harness,
  memory, skills or configuration. Add adapter manifest, tool interception,
  scoped Read and write translation; add a second harness only after parity.
- Acceptance: before/after hashes prove existing agent config/skills/memory
  untouched; tool boundary blocks shell/native/unknown mutations; approved
  write reaches COMPLETED through daemon/worker/verifier/reviewer; bypass tests
  fail closed; restart preserves state and does not replay.

### W5 — Packaging and operations

- Service install/upgrade/rollback/uninstall, identity provisioning, ACL
  validation, health/diagnose, backups/restores and audit export. No production
  deployment in this proposal.
- Acceptance: upgrade and rollback preserve protected state/config; uninstall
  retains governance audit/state; invalid ACL/symlink/reparse/special files
  fail closed; signed/versioned components verify before activation.

### W6 — Conformance, adversarial and release gate

- Run the same governance conformance/adversarial scenarios plus Windows-
  specific negative cases; collect raw evidence on a disposable Windows host.
- Acceptance: all required tests pass; unsupported capability cases suspend or
  deny, never downgrade ENFORCE to OBSERVE; independent review accepts before
  any production use.

## 5. Acceptance criteria (release gate for this proposal)

- Governance core has zero Windows-name/harness-specific imports or behavior.
- Existing agents' harness, memory, skills and configuration are unchanged.
- OS enforcement holds with adapter removed/disabled: protected workspace is
  not writable by builder SID; governance keys/state/approvals are not readable
  by builder/worker/verifier SIDs.
- Named-pipe client identity comes from kernel SID/process verification; no
  caller-supplied role/identity is accepted.
- Every mutation is exact-path, exact-content/permit-bound, single-use and
  replay/stale/ambiguous-crash safe.
- Verification cannot write snapshot/workspace, cannot reach network by
  default, and is bounded by Job Object resource limits; failure/timeout never
  counts as pass.
- Required capabilities missing/unverifiable => fail closed/suspend; no
  implicit OBSERVE downgrade.
- Full regression, adversarial conformance, packaging/rollback and disposable
  Windows-host validation evidence is independently reviewed.

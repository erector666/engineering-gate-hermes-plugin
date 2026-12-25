# Engineering Gate

**Standalone, harness-independent governance authority for AI-agent file mutations.**

Engineering Gate is not an agent framework and does not own an agent runtime. A dedicated governance daemon is the single authority for policy, approval, review, execution permits, verification and audit. Hermes and Claude Code adapters are thin translation layers: they forward supported `write_file(path, content)` requests to the daemon over authenticated local IPC and never authorize, execute or verify mutations themselves.

> **Release status:** `main` is the sole authoritative branch at the v1.0.0 release-candidate baseline. Linux and native Windows are supported; Hermes 1.0.3 and Claude Code 2.1.143 are the tested harnesses. No production deployment or public release artifact has been published. Existing release-candidate and archive tags are preserved.

## Architecture

```text
Agent harness (Hermes 1.0.3 / Claude Code 2.1.143)
        │  declared tool + trusted task binding
        ▼
Adapter boundary (hook / middleware / MCP)
        │  authenticated local IPC
        ▼
Governance daemon ── policy, lifecycle, approval, review evidence, audit
        │                    │
        │ signed permits     │ signed review / verification evidence
        ▼                    ▼
Execution worker        Verification worker/supervisor + independent reviewer service
        │
        ▼
Authorized file mutation, readback and verification
```

- **Governance core** (`engineering-gate/engineering_gate_core/`): lifecycle, policy, signed authorization, single-use permits, review evidence, budgets and verification contracts.
- **Standalone daemon** (`engineering-gate/engineering_gate_daemon/`): protected state, approval receipts, IPC role separation, migration, backup/restore and audit.
- **Execution worker** (`engineering-gate/engineering_gate_worker/`): signed-permit, write-only worker using dir-relative/no-follow file operations in its protected workspace.
- **Verification worker/supervisor** (`engineering-gate/engineering_gate_verification/`): restricted execution of frozen verification commands plus independent observation validation.
- **Reviewer service** (`engineering-gate/reviewer_service/`): separate operator-run signing process with a provider-neutral backend and private signing key.
- **Harness adapters** (`engineering-gate/adapters/`): thin Hermes and Claude Code adapters plus the shared `ThinHarnessAdapter` IPC client.
- **Optional read-only dashboard** (`engineering-gate/engineering_gate_oversight_service/`): local loopback oversight view; never part of the authorization path.

## Supported platforms and harnesses

| Area | Supported | Notes |
|---|---|---|
| Operating system | Linux with systemd; native Windows (no WSL) | Linux uses Unix sockets and systemd units. Native Windows was verified on an elevated `windows-latest` runner with SCM services, protected SIDs/ACLs and named-pipe IPC. |
| Python | 3.11+ | Runtime dependency range: `cryptography>=46,<51`; native Windows additionally requires `pywin32`. |
| Harness | Hermes 1.0.3 | Loaded through Hermes native plugin discovery as `hermes_plugins.engineering_gate`; registers `pre_tool_call`, `tool_execution` middleware and the `engineering_gate.gate_write_file` tool. |
| Harness | Claude Code 2.1.143 | `PreToolUse` hook + stdio MCP server exposing only `gate_write_file`. |

Hermes 0.21.4 and its Telegram approval broker are unsupported. No supported adapter imports Telegram or owns profile-local governance/approval state.

## Enforcement coverage

| Surface | Coverage | Enforcement owner |
|---|---|---|
| Exact `write_file(path, content)` | Allowed only through the Gate tool/MCP path with trusted task, plan revision, plan digest and approval-request binding | Adapter + daemon approval/policy + signed execution permit + worker |
| Authorized file mutation | Daemon consumes a single-use approval permit; execution worker writes only the exact bound target/content in the protected workspace | Daemon + execution worker + OS workspace permissions |
| Restricted verification commands | Only frozen required verification commands run under the dedicated verifier identity with bounded resources/output | Verification worker/supervisor + daemon |
| Native harness writes, edits, shell/terminal, patch/skill management | Denied by adapter hooks/middleware; unknown tools and malformed inputs fail closed | Adapter + daemon default-deny + OS permissions |
| Remote API, arbitrary MCP, database, deployment, arbitrary local execution | Unsupported and denied | Daemon/adapters/OS boundaries |
| Human approval | Daemon-owned request/receipt/consumption; authenticated approval CLI using OS role identity | Daemon + operator roles |

The normalized mutation surface is `write_file`. Hermes exposes it as `gate_write_file`; Claude Code exposes it as `mcp__engineering_gate__gate_write_file`. Verification commands are not exposed as a customer mutation surface; they execute only from a daemon-frozen verification plan.

## Independent authorization and verification

- The daemon, not a harness, owns task lifecycle, policy evaluation, approval receipts, reviewer configuration, single-use permits, budgets and audit.
- A separate reviewer service validates plan/result evidence with a private signing key; the execution worker accepts only signed, permit-bound writes.
- A verification worker runs frozen required tests in a restricted identity/namespace/sandbox context; the supervisor validates the bound observations and snapshot digest before the daemon accepts the result.
- IPC peers are authenticated by OS identity (Unix peer credentials on Linux; restricted Windows named pipes/SIDs on Windows). Request/response substitution, replay, stale bindings, wrong fingerprints and unavailable daemons fail closed.

## Human intervention

Human intervention uses the shared `engineering_gate_interaction` contract:

- `InterventionRequest` binds request ID, task, plan revision/digest, kind, expiry, prompt and trusted fallback command.
- `HumanDecision` binds the exact request digest, human identity, allowed decision and timestamp.
- `InterventionBroker` deduplicates requests and calls the adapter's resumption callback only after a valid decision.
- Adapters that provide a native UI can use the native delivery/resumption callback path. Hermes 1.0.3 and Claude Code 2.1.143 currently declare no native in-harness approval UI and use the authenticated daemon approval CLI fallback.
- Denied or rejected approvals never authorize a mutation. After a valid human approval/consumption, the same Gate call can resume; execution still requires a valid single-use permit.

## Optional oversight dashboard

The dashboard is optional and read-only. It runs on `127.0.0.1` under a dedicated non-login OS identity, reads projections through the daemon's `oversight` role, and has no approval or mutation IPC. Provisioning uses `dashboard-provision` and `dashboard-health`; dashboard downtime never blocks governed work. See [dashboard packaging](docs/development/dashboard-d5-packaging.md).

## Installation and operations

- **Release artifacts:** `scripts/build_release_artifacts.py` creates a clean `git archive` source package, SHA-256 manifest and release notes; `scripts/verify_release_artifacts.py` verifies provenance and integrity. See [release artifacts](docs/release/RELEASE_ARTIFACTS.md).
- **Linux:** follow [controlled installation](docs/release/INTERNAL_ALPHA_INSTALL.md) for the systemd staging/install, identity provisioning, approval CLI, optional dashboard and rollback/uninstall workflow. Installation is staged and preserves protected data/config across upgrade, rollback and uninstall.
- **Windows:** follow [native Windows installation](docs/release/WINDOWS_INSTALL.md) for elevated install, SCM service health, upgrade/rollback, backup/restore/audit export and retained-data uninstall.
- **Reviewer service:** see [reviewer service documentation](engineering-gate/reviewer_service/README.md) for provider configuration and signing-key separation.
- **Requirements:** dedicated OS identities for daemon, execution worker, verification worker, reviewer and approver/builder roles; protected private directories; local-only sockets/named pipes; no credentials in docs, source or shell history.

## Security limitations

- Gate governs declared file-write mutations only. It is not a general-purpose sandbox, VM boundary or replacement for host/OS containment.
- Tool-level checks are not OS isolation. Builder/worker/verifier role separation depends on correctly provisioned Unix UIDs/groups or Windows SIDs/ACLs.
- Verification runs frozen project tests; a verification failure can occur after a committed write and does not automatically roll back that write.
- Snapshot files are immutable copies of workspace content; confidentiality depends on protected storage and operator handling.
- External builder harness inference is not observable or budget-enforced by the daemon. Reviewer inference budgets and mutation/operation budgets are daemon-owned.
- Reviewer correctness and provider billing are not independently certified; external invoice reconciliation is not implemented.
- Unsupported remote/API/MCP/database/deployment operations remain default-deny. Remote connectors are not enabled in this release.
- Native Windows and Linux sandbox behavior depends on supported host OS features and permissions; it is not a general compliance or security certification.
- The dashboard is optional and loopback-only; it is not hardened for public internet exposure.

## Development and verification

Run the supported test suite from the repository root:

```bash
python -m pip install -r engineering-gate/requirements.txt pytest
PYTHONPATH=engineering-gate:packaging python -m pytest -q tests
```

Native Windows-only tests are skipped on Linux. Native Hermes integration evidence requires the Hermes 1.0.3 reference source (`HERMES_SOURCE_ROOT`) and runs through the registered Hermes plugin loader; Claude Code lifecycle evidence runs through real Claude Code/MCP. Direct `ThinHarnessAdapter` tests are protocol conformance checks, not native harness proof. See `docs/development/hermes-compatibility.md` and `docs/development/phase9-harness-independence.md`.

## Licensing and third-party notices

Engineering Gate is distributed under the repository's [MIT License](LICENSE). Dependency and redistribution information is recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [docs/legal/LICENSING_AUDIT.md](docs/legal/LICENSING_AUDIT.md). No license or repository-visibility change is made by this release preparation.

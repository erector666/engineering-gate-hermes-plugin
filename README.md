# Engineering Gate

**Cryptographically authorized, independently reviewed execution for AI agents.**

Engineering Gate is a Python governance core with a Hermes adapter that intercepts supported agent mutations, binds authorization to exact operations, executes approved writes itself, and records observed verification evidence.

> Development preview: v6 signed-mutation authorization work on the `engineering-gate-v5-binding-audit` branch. Hermes integration v1.0.0 routes protected writes through the standalone daemon. This project remains a development preview, not a general-purpose security sandbox.

## Execution lifecycle

```text
Task and inspection evidence
  -> Plan and blast-radius review
  -> Human approval of canonical plan packet
  -> Intercept final write arguments
  -> Independent reviewer verdict (Ed25519 signed)
  -> Reserve durable single-use authorization
  -> Gate-owned write
  -> Readback, verification and execution audit
```

## Implemented capabilities

| Control | Current implementation |
| --- | --- |
| Plan approval | Daemon-issued approval receipts bind task, plan revision, workspace and request; Hermes uses the trusted daemon CLI fallback. |
| Exact mutation authorization | Signed verdict binds task, plan digest, proposal digest and reviewer/implementer identity. |
| Signature verification | Ed25519, canonical JSON, trusted reviewer keys, freshness checks and fail-closed verification. |
| One-shot authorization | Durable ACTIVE → RESERVED → CONSUMED / CONSUMED_UNCERTAIN lifecycle; expired or revoked active leases cannot be reserved. |
| Gate-owned execution | Hermes exposes `gate_write_file`, which sends exact `write_file(path, content)` operations to the daemon and worker. |
| Execution evidence | Artifact digest, readback and verification; committed writes with failed verification are distinguished from denials. |
| Independent reviewer | Separate operator-run Linux process, Unix socket peer-credential checks, private signing key, bounded requests and configurable quotas. |
| Fail-closed adapter | Unsupported tool calls and unavailable authorization paths are blocked within the protected Hermes dispatch boundary. |

Default maximum reviewer freshness and active lease lifetime are both 300 seconds. Revocation after durable reservation does not cancel an already-reserved attempt. See the [signed authorization contract](docs/development/signed-authorization.md) for precise semantics.

## Architecture

- [Governance core](engineering-gate/engineering_gate_core/): state machine, authorization policy, signed verdicts, mutation leases, execution and verification.
- [Hermes adapter](engineering-gate/adapters/hermes/): exact read and Gate write tools; every mutation routes through daemon IPC. Configure a mode-0600 `engineering-gate-daemon.json` in the active Hermes profile home. Hermes has no Telegram dependency or in-adapter approval UI.
- [Reviewer service](engineering-gate/reviewer_service/README.md): separate signing service, operator key lifecycle and deployment prerequisites.
- [Phase 2 daemon foundation](docs/architecture/phase2-daemon.md): protected daemon-owned SQLite state, dedicated service identity, key separation, migration and backup/restore skeleton.
- [Phase 3 IPC and human approval](docs/architecture/phase3-ipc-approval.md): versioned Unix-socket IPC, OS peer-role separation, independent approval CLI, receipts and deterministic policy waivers.
- [Phase 4 local execution boundary](docs/development/phase4-local-execution.md): signed one-shot local permits, durable permit ledger, separate execution worker UID/socket, OS read-only builder workspace, thin harness request bridge and default-deny remote boundary.
- [Phase 5 verification boundary](docs/development/phase5-verification.md): immutable snapshots, protected manifests, trusted evidence validation and isolated no-network verification worker.
- [Phase 6 review producers](docs/development/phase6-review-producers.md): daemon-owned automatic plan/result review, semantic risk policy, signed evidence persistence, and cache/authorization separation.
- [Phase 7 operational safeguards](docs/development/phase7-operational-safeguards.md): durable task budgets, retry fingerprints, signed escalation evidence, cancellation controls and operations status.
- [Phase 8 packaging and migration](docs/development/phase8-packaging-migration.md): independently versioned manifests, staged install/uninstall/upgrade/rollback, fail-closed diagnostics, sanitized Hermes state migration and deterministic benchmark evidence.
- [Phase 9 harness independence](docs/development/phase9-harness-independence.md): second real harness (Claude Code 2.1.143) thin daemon-IPC/MCP/hook adapter, same conformance suite, real DeepSeek model lifecycle through COMPLETED, packaged worker/verifier/reviewer stack validation and compatibility matrix.
- [Tests](tests/): core and adapter regression tests, including replay, revocation, expiry, crash recovery, identity mismatches, dispatch bypass and approval-packet races.

The core is separated from the Hermes adapter; other harness integrations are not established by this repository.

## Current scope and security boundary

- This branch is declared compatible and tested only with Hermes 1.0.3 (Dave Hermes Phase 1 reference, source commit `0d1146454c1f98757ec420f14ab480c29dc8367e`). Hermes 0.21.4 is unsupported; no legacy Telegram approval broker is included in the Hermes adapter release. See [plugin manifest](engineering-gate/plugin.yaml).
- Hermes mutation support is limited to the Gate-owned `gate_write_file` tool with exact `path` and `content` fields (normalized to daemon `write_file`). Shell commands, Git pushes, deployments, database writes and arbitrary API mutations are not supported execution operations.
- Tool-level enforcement is not OS isolation. Direct filesystem access, alternative processes or execution paths outside the protected dispatcher require separate containment.
- Reviewer separation depends on operator-provisioned OS identities, socket permissions and trusted key management.
- Phase 6 review producers are provider-neutral. The daemon can load a protected `reviewer-config.json` and use the bounded Unix-socket `SocketReviewProvider`; the separate reviewer service owns its injected backend and private signing key. This is deployment configured and does not require a Hermes instance install. The socket round trip and signature checks are covered locally; live external model and multi-UID deployment behavior have not been exercised.
- A failed verification can occur after a committed write; verification failure is not automatic rollback.
- Regulatory certification, institutional compliance workflows and enterprise production readiness are not claimed.

## Development and verification

Use an isolated Python environment with the dependencies declared in [requirements.txt](engineering-gate/requirements.txt) and [plugin.yaml](engineering-gate/plugin.yaml). The reviewer service requires Linux for its peer-credential boundary.

From the repository root, a local reviewer-service test entry point is:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r engineering-gate/requirements.txt pytest
PYTHONPATH=engineering-gate python -m pytest -q tests/reviewer_service
```

These tests use synthetic or mocked provider transport; they do not prove live provider availability. Hermes integration tests require the pinned host and appropriate fixture setup. Test definitions are present, but this README does not claim a fresh independently executed passing suite.

**Do not use the legacy `setup.sh` as a v6 installer.** It is a v4 copy-only installer. Follow the [reviewer service documentation](engineering-gate/reviewer_service/README.md) and [signed authorization contract](docs/development/signed-authorization.md) for provisioning requirements. Do not activate the service or use production credentials merely to run development tests.

## Status

The `phase3-ipc-approval` development branch contains Phases 3 through 9 implementation work, including the Phase 9 Claude Code second-harness conformance evidence. Phase 8 benchmark limitations below remain unchanged. Phase 8 packaging supports staged releases; host provisioning is root-only and has not been deployed or validated on a disposable production-like host. Hermes capability is exactly the daemon-backed `gate_write_file`; its native write/shell tools, remote API, MCP, database and deployment surfaces remain unsupported. A missing or invalid adapter manifest does not weaken OS or remote enforcement. Migration accepts legacy SQLite state only through the daemon sanitizer; approvals and leases are invalidated, and no real Hermes profile migration is claimed. Rollback changes the release pointer but does not reverse schema changes; use protected backup/restore where needed. The frozen real-model controlled agentic candidate was run from clean commit `a5ca550` across three independent 3-trial runs (real DeepSeek builder/reviewer calls): all runs had completion 100%, false approvals 0, false rejections 0, correction cycles 0, and daemon IPC authorization p95 ≈7–8 ms (ceiling 250 ms); aggregate and median metrics meet every ADR-0012 threshold (model-call/wall/input/output/cost within baseline tolerances). One individual run exceeded output-token/cost tolerance due model response variance; raw runs are preserved. Disposable systemd validation passed install, health, synthetic migration, running-service upgrade v1.0.0→1.0.1, running-service rollback to 1.0.0, preserved config/key/logical state, and uninstall. See `evidence/phase8/final/` for raw evidence and exact limitations. No second-harness portability, Phase 9, production deployment or master merge is claimed. See the Phase 8 guide for prerequisites and limitations.

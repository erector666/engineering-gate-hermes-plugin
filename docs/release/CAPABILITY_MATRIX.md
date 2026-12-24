# Integrated baseline capability matrix

Status: consolidated development baseline; no production claim.

| Capability | State | Evidence / notes |
| --- | --- | --- |
| Portable governance lifecycle/policy/approval/permit core | Included | Supported regression suite |
| Trusted daemon IPC and ownership binding | Included | Phase 3-4 tests |
| Restricted execution worker and exact permit write | Included | Phase 4-5 tests; Linux stack |
| Immutable verification snapshots and restricted verifier | Included | Phase 5 tests; hardened systemd unit |
| Review producers, signed evidence and providers | Included | Phase 6 tests |
| Budgets, usage, cancellation, operations safeguards | Included | Phase 7 tests |
| Packaging install/upgrade/rollback/uninstall | Included | Packaging/phase 8-9 tests; alpha CLI |
| Hermes 1.0.3 adapter conformance | Included | Phase 9 conformance |
| Claude Code 2.1.143 adapter conformance | Included | Phase 9 conformance |
| Dashboard D0 read contract | Included | Oversight tests |
| Dashboard D1 read-only authority projection | Included | Oversight tests |
| Dashboard D2 GET/HEAD service, auth, scope, rate limits | Included | Oversight service tests |
| Dashboard D3 offline read-only UI | Included | Browser/UI tests |
| Dashboard D4 security/conformance | Included | `tests/oversight_d4` |
| Real governed daemon/worker/verifier evidence ingestion | Included | `scripts/dashboard_real_governed_session.py` |
| Native Windows W0 capability proof | Included | W0 evidence/tests |
| Native Windows W1/W2 authority/worker | Included for development | SCM proof + mutual auth + replay/ACL evidence |
| Elevated SCM service isolation | Proven on disposable runner | GitHub W1/W2 proof |
| Mutual authority/worker IPC authentication | Proven | Ed25519 challenge/dispatch + kernel worker identity |
| OS-backed Windows workspace/state protection | Proven | AppContainer/ACL evidence |
| Malformed-frame explicit protocol rejection | Included | Local proof strengthening |
| Windows W3 native verification worker | Separate branch only | `w3-native-verification`; not merged here |
| Windows W4 existing-agent adapters | Not implemented | Future phase |
| Windows W5 packaging/operations | Not implemented | Future phase |
| Windows W6 conformance/release gate | Not implemented | Future phase |
| Harness-native intervention UX | Proposal only | Preserved interaction contract; not implemented |
| Dashboard packaging/internal alpha | Not implemented | Future phase |
| Additional harness adapters | Not implemented | Future phase |
| External builder inference metering and remote operations | Unsupported | Default-deny / documented limitation |
| Production deployment / master integration | Not authorized | Not performed |

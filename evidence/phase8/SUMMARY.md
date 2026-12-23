# Phase 7 corrections + Phase 8 evidence — 2026-12-23

## Phase 7 review corrections
- Per-request usage accounting across tool-loop rounds and failed requests; remaining daemon budget limits are passed to the reviewer and checked before each provider request.
- Signed usage/model reports bind request counts, measured/estimated/unavailable token and cost classes; unavailable mandatory measurements conservatively consume reservations and suspend high/critical reviews.
- Signed Ed25519 out-of-band cancellation envelopes with daemon-key verification by execution and verification workers; tampered/wrong-binding markers fail closed; verification subprocess process groups are killed and cancelled evidence is rejected.
- Escalation attestations bind provider/model/capability targets and must match subsequent signed model/usage reports; mismatches suspend before review transition.
- Operations backup companion schema v2 validates and conservatively suspends restored non-completed operational authority.

## Phase 8 packaging and migration
- Independently versioned component manifests with protocol compatibility and capability declarations; Hermes adapter declares exact write_file surface and honest escalation/cancellation capabilities.
- Reproducible staged install/uninstall/upgrade/rollback with SHA-256 manifests, versioned releases, current pointer, protected pre-upgrade state backup/restore, systemd unit templates for dedicated identities and hardened services.
- Health/diagnose/version/list-components packaging CLI; existing protected audit/telemetry interfaces preserved without dashboard UI.
- Hermes legacy state migration through sanitizer with dry-run, backup, report, authority invalidation and fail-closed malformed input.
- Conformance suite covering manifests, staged lifecycle, migration, upgrade/rollback, health diagnostics and negative capability checks.

## Raw test evidence

- tests/phase8 — 5 passed (`pytest-phase8.txt`)
- tests/phase7 — 9 passed (`pytest-phase7.txt`)
- tests/phase6 — 34 passed (`pytest-phase6.txt`)
- Phase 4 focused — 27 passed (`pytest-phase4-focused.txt`)
- Phase 5 focused — 15 passed (`pytest-phase5-focused.txt`)
- Backup regression — 12 passed (`pytest-backup.txt`)

## Performance gate (ADR-0012 applied thresholds)

Candidate benchmark: `benchmark-candidate.json`, `benchmark-stdout.txt`, `benchmark-meta.txt`.
- false approvals: 0 (pass)
- task completion: 100% vs 100% baseline (pass, min 98%)
- false rejection rate: 0% vs 0% (pass)
- authorization p95: 0.3157 ms vs 250 ms ceiling (pass; optimization target 50 ms)
- wall time: within 1.10× baseline (pass)
- model calls, input/output tokens, cost per success, correction median/p95: explicitly unmeasured (deterministic frozen harness has no model calls); separate controlled agentic candidate not run.
- candidate harness records the current durable approval-consumption step; frozen baseline config/results remain unchanged.

## Limitations
- No live external agentic candidate benchmark was run; only deterministic frozen-baseline thresholds were enforced. No Phase 9/second-harness portability claim.
- Host provisioning/systemd installation is implemented/validated in staged tests only; not deployed or validated on a disposable production-like host.
- Migration tested with synthetic legacy fixtures only; no real Hermes profile migration claimed.
- Rollback pointer does not reverse schema/data changes; use protected backup/restore.
- No deployment or master merge.

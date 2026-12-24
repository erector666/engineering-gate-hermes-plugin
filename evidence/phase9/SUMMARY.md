# Phase 9 — Harness independence acceptance evidence

Exact source SHA for all evidence runs: `162cf0dd5a6b743130f7816997bebf0408e44157` (clean, source_dirty=0).

## Second harness selection
Claude Code 2.1.143 selected as second real harness: mature hook (`PreToolUse`) and stdio MCP interception, configurable Anthropic-compatible provider. Live lifecycle used configured DeepSeek Anthropic-compatible endpoint (`https://api.deepseek.com/anthropic`, model `deepseek-v4-pro`); no new Hermes instance or hardcoded provider credential.

## Results
- `pytest-phase9-phase8.txt`: **16 passed in 27.38s** (same conformance suite over Hermes and Claude Code profiles, Claude Code real-model lifecycle through COMPLETED, Phase 8 packaging/conformance regressions).
- `pytest-phase7-phase6.txt`: **43 passed in 61.06s** (operational safeguards + real daemon/worker/verifier/reviewer lifecycle regression).
- `hermes-complete-lifecycle.json`: **4 passed / 0 failed** (Hermes 1.0.3 reference source complete lifecycle scenarios).
- `packaged-stack-acceptance.json`: **PASS** from source SHA `162cf0d...` (clean disposable `/opt` prefix, generated daemon systemd unit + packaged worker/verifier/reviewer as transient systemd services with dedicated identities; high-risk semantic plan review -> approval -> worker write -> accepted verification -> semantic result review -> handoff -> COMPLETED; all temp units/paths cleaned).
- `claude-live-model-result.json`: real Claude Code/DeepSeek model result `DONE`, `is_error=false`; live test asserted daemon-owned write/verification/review/handoff through COMPLETED.
- `core-diff.txt`: **0 lines** — no modifications under `engineering-gate/engineering_gate_core/` vs Phase 8 source `80cf970`.
- `meta.txt`: exact source SHA and clean status.

## Compatibility matrix
See committed `docs/development/phase9-harness-independence.md`: Hermes 1.0.3 and Claude Code 2.1.143 both declare exact `write_file`; both deny shell/native/unknown/remote operations; daemon owns lifecycle, policy, approval, permits, verification, semantic review, escalation and operational authority. Claude Code declares model escalation and inference cancellation unsupported; daemon suspends/blocks when mandatory. Hermes remains tested 1.0.3 only.

## Adversarial conformance suite (same cases, both harness profiles)
- unauthorized out-of-scope write denied, no mutation
- shell bypass denied
- unknown/native mutating tools denied
- approval receipt replay denied
- stale revision denied
- trusted cancellation blocks adapter write
- exhausted operational budget blocks adapter write
- daemon unavailability fails closed
- OS-backed builder direct write fails when adapter is bypassed; protected workspace unchanged

## Preserved Phase 8 limitations
Phase 8 benchmark evidence and its disclosed limitations are unchanged: the frozen real-model candidate had PASS/PASS/FAIL independent runs with one run exceeding output-token/cost tolerance due model variance, while aggregate/median metrics met ADR-0012 thresholds; raw failed run retained. No universal performance improvement is claimed. No dashboard, production deployment, master merge or Phase 10 work.

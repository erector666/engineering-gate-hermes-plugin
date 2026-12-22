# ADR-0008: Packaging and conformance

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

The current release mixes a Hermes plugin, a core package, a reviewer service and an installer. A harness-agnostic runtime needs independently versioned components, adapter capability declarations and a way to prove each adapter enforces the same boundaries.

## Decision

1. Package the **daemon**, **Gate CLI**, **execution worker**, **verification worker**, **reviewer provider adapters** and each **harness adapter** as independently versioned components with a compatibility matrix.
2. Every harness adapter ships a **capability manifest** declaring supported mutation surfaces, human-approval channel support and **model escalation capabilities**. Unsupported escalation causes the daemon to suspend the task (ADR-0009), not to silently continue.
3. Conformance tests cover lifecycle/policy behavior, fail-closed behavior, adapter-disabled OS enforcement, OS identity, local/remote mutation coverage, human approval, reviewer policy, worker isolation and denial of unsupported operations.
4. Installation provisions users, directories, sockets, systemd units, workspace restrictions and credential-broker/connector policies. Uninstall/rollback has a documented procedure.
5. A missing, mismatched or unavailable adapter does not weaken OS/remote-backed enforcement; the installation fails closed for mutations.
6. The legacy `setup.sh` is not a valid installer for this architecture.
7. **Second-harness conformance:** before claiming harness-agnostic portability, a second harness adapter must pass the same mandatory conformance suite against the **unchanged core** (no core modifications to accommodate it). Portability is demonstrated by a second adapter, not asserted from the first.

## Consequences

- Adapter releases cannot be promoted on unit tests alone.
- Compatibility checks are explicit; silent protocol drift is a release blocker.
- Each supported harness requires its own conformance evidence.
- Current Hermes pin (`plugin.yaml:9`) and mixed repo layout are transitional only.

## Acceptance tests

- Disposable-host installation provisions daemon/user/CLI/workers/socket/workspace restrictions and passes OS access tests.
- Adapter conformance suite runs per declared capability and negative tests for undeclared/unknown surfaces.
- Missing/mismatched/disabled adapter still leaves agent unable to write protected workspace or use governed remote resources.
- Unsupported model escalation produces task suspension and no further mutation.
- Second-harness conformance runs same suite against unchanged core; core diff/review empty; second adapter covers declared surfaces and fail-closed behavior; no portability claim before it passes.
- Upgrade/rollback tests preserve state format, keys and audit; no unsupported harness claim.

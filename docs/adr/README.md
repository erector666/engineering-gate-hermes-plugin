# Engineering Gate — Architecture Decision Records

Status: **Phase 0 architectural decisions — accepted direction, not implemented.**
Date: 2026-12-22

These ADRs record the refactor decisions for making Engineering Gate a harness-agnostic governance runtime. They preserve the existing lifecycle and implemented guarantees. Proposed controls are not claimed as implemented.

| ADR | Decision |
|---|---|
| [0001](0001-os-isolation-daemon.md) | Dedicated Linux user + systemd daemon; separate reviewer and daemon keys; OS read-only workspace and scoped execution worker |
| [0002](0002-transport-ipc.md) | Unix sockets with OS peer authentication and versioned protocol |
| [0003](0003-human-approval.md) | Independent authenticated Gate CLI; configurable deterministic organizational approval policy |
| [0004](0004-ai-reviewer-policy.md) | Pluggable reviewer providers; risk-based semantic review; evidence caching only; no reusable authorization |
| [0005](0005-mutation-coverage.md) | Default-deny mutation policy across local filesystem and remote surfaces; OS restrictions do not protect remote resources |
| [0006](0006-state-storage.md) | Protected daemon-owned SQLite; reviewer public-key registry; separate authorization keys |
| [0007](0007-verification-worker.md) | Separate execution worker and verification worker; neither can access governance state, keys or daemon credentials |
| [0008](0008-packaging-conformance.md) | Versioned daemon, CLI, workers and adapters; mandatory conformance tests; escalation capability declarations |
| [0009](0009-operational-safeguards.md) | Budgets, progress detection, daemon-policy model escalation, review caching, crash recovery, immutable snapshots, risk policy and prompt-injection resistance |
| [0010](0010-execution-worker-and-remote-boundaries.md) | Exact worker permissions and local-vs-remote mutation enforcement |
| [0011](0011-automatic-plan-and-result-review-producers.md) | Automatic PlanReview and ResultReview producers; semantic review at policy milestones |
| [0012](0012-performance-acceptance-gates.md) | Controlled baseline benchmarks and measurable performance acceptance gates |

Related documents:

- [Trust-boundary specification](../architecture/trust-boundary.md)
- [Dependency-ordered implementation plan](../architecture/implementation-plan.md)

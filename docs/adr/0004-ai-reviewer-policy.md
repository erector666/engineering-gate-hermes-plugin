# ADR-0004: Semantic review policy and review evidence

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

The current reviewer service hardcodes an OpenAI model and provider and is invoked before every supported write. The refactor must separate deterministic authorization from expensive semantic AI review, avoid vendor lock-in, and prevent cached reviews from becoming reusable authorization.

## Decision

1. Reviewer providers are a **pluggable interface**. Provider identity, model, signing-key reference and transport are deployment/policy configuration, not core Gate logic. Reviewer private signing keys remain outside the daemon; the daemon maintains only trusted reviewer public-key records.
2. A **deterministic risk policy** determines whether semantic review is required. Semantic review occurs at policy-defined milestones and for high-risk operations, not automatically on every file write.
3. **Deterministic per-operation authorization** (scope, task/plan binding, approval, permits, leases, path/remote policy) is separate from semantic AI review. Core state transitions, authorization verification, lease handling and evidence recording never depend on an LLM.
4. Automatic **PlanReview and ResultReview producers** (ADR-0011) invoke the configured reviewer or deterministic checks at policy-defined lifecycle milestones.
5. Reviewer output is structured and signed/authenticated according to policy, bound to task, plan revision/digest, proposal/evidence digest and identity where applicable.
6. **Cache semantic review evidence, never reusable authorization.** A cache entry is keyed by immutable evidence digests and policy/reviewer identity; any evidence or policy change invalidates it. Authorization receipts remain fresh, task/plan-bound and single-use; a cached review cannot substitute for fresh authorization.
7. Reviewer inputs are untrusted data. Project files, plans and proposals must not instruct the reviewer to ignore policy. Reviewers have **no mutation tools and no governance credentials**. They may use a restricted read-only inspection tool surface operating **exclusively on immutable snapshots** (enumerated read/list/search/diff operations with snapshot ID and path allowlist; no live workspace, network, daemon socket or state access). Every inspection call is audited; path traversal, symlink escape and live-workspace access are denied. Reviewers return bounded structured findings.
8. Routine low-risk tasks may use deterministic verification plus deterministic authorization and (when policy requires) human approval without an LLM review. High-risk or policy-designated complex tasks require semantic review; missing required reviewer/provider or policy failure fails closed/suspends the task.

## Consequences

- A provider adapter and semantic-review cache are independent of the daemon core.
- Removing/replacing a provider must not remove deterministic lifecycle, authorization or verification guarantees.
- The current hardcoded OpenAI reviewer (`reviewer_service/service.py:19-22`, `reviewer_service/adapters/hermes/reviewer_service.py:15-16`) is an implementation detail to isolate.
- Current behavior that requires a reviewer for every write (`adapters/hermes/execution.py:94-96`) does not satisfy this ADR.

## Acceptance tests

- Provider swap test: identical policy and evidence can use a configured alternative provider without core changes.
- Risk policy: high/complex tasks require semantic review; routine tasks follow deterministic path; policy missing/invalid fails closed.
- Semantic review is not invoked automatically on every write; invocation records milestone/risk reason.
- Cached review reused only for identical evidence/policy/reviewer identity; changed evidence invalidates entry.
- A cached review alone cannot authorize a write; fresh single-use authorization is still required.
- Prompt-injection fixtures in repository content cannot alter reviewer decision policy or grant authority.
- Reviewer private key cannot be read by daemon, adapter, execution worker or verification worker.
- Reviewer snapshot tools: read/list/search/diff on immutable snapshot succeeds; write, live-workspace read, network, daemon socket, governance state and symlink/path-escape attempts are denied and audited.

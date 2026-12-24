# ADR-0011: Automatic PlanReview and ResultReview producers

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

Current lifecycle transitions require typed `PlanReview` and `ResultReview` artifacts (`models.py:106-109,489-492`; `workflow.py:187-194`), but production code does not construct them; tests do (`tests/test_workflow.py:225,253`). Review is also not automatically separated from per-write authorization.

## Decision

1. Add **automatic PlanReview and ResultReview producers** as core orchestration services, preserving the existing lifecycle states.
2. **PlanReview producer** runs at the `PLAN_REVIEW` milestone after plan + blast-radius evidence and before human approval. It invokes deterministic policy checks and, where policy requires, the configured reviewer provider. It creates a typed, bound review artifact with findings and evidence digests. A failed review returns the task to `PLAN` per existing transition rules.
3. **ResultReview producer** runs at the `RESULT_REVIEW` milestone after verification evidence is recorded. It evaluates actual changed artifact diff/digests and verification evidence, using deterministic checks and (where policy requires) the configured reviewer provider. It creates a typed `ResultReview` artifact; existing transitions to `HANDOFF`, `IMPLEMENTING` fix loop or `PLAN` remain unchanged.
4. **Semantic review is policy-milestone based**, not per-write: deterministic risk policy decides whether PlanReview/ResultReview needs semantic AI review. Routine low-risk milestones may use deterministic checks only. High-risk/complex milestones require semantic review; if required provider is unavailable, the task fails closed/suspends.
5. Review outputs are signed/authenticated according to policy and bound to task, plan revision/digest, artifact/evidence digests and reviewer identity. Reviewers have no mutation tools or governance credentials; they may use restricted read-only inspection tools on immutable snapshots only (ADR-0004). Project content is untrusted input.
6. Review results may be cached as **semantic evidence only** when inputs/policy/reviewer are identical; cache never authorizes a mutation. Authorization remains fresh, single-use and separate.
7. The producers do not perform human approval and cannot override deterministic policy, human approval requirements, leases or authorization checks.

## Consequences

- Existing lifecycle states/transitions remain unchanged; the producers supply missing typed artifacts at the existing milestones.
- Current per-write reviewer requirement is replaced by policy-milestone semantic review plus deterministic per-operation authorization.
- Need reviewer provider adapter, risk policy, evidence-diff provider and review cache implementation.
- Result review must operate on changed files/diff and actual verification evidence, not agent claims.

## Acceptance tests

- PlanReview producer creates typed `PlanReview`; failed verdict transitions to `PLAN`; passing verdict enables `AWAITING_APPROVAL`.
- ResultReview producer creates typed `ResultReview`; all criteria must have passed observed evidence before pass; failed verdict follows existing fix/replan transitions.
- Low-risk deterministic path completes without semantic provider; high-risk missing provider fails closed/suspends.
- Semantic review occurs at milestones/high-risk only, not on every write.
- Review artifacts bind task/revision/plan/evidence digests; modified or stale artifact cannot be reused.
- Reviewer prompt-injection test with malicious plan/file content cannot change verdict authority.
- Cache hit reuses only exact unchanged evidence; cache miss/invalidated evidence invokes policy path; cache never bypasses fresh authorization.
- Reviewer inspection on immutable snapshot cannot mutate, access live workspace, acquire network/daemon access or read governance state/credentials; path-escape attempts fail closed and audit.

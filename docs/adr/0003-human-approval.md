# ADR-0003: Human approval

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

Engineering Gate requires approval of the exact plan revision before mutation where policy requires it. The current Hermes adapter uses Telegram approval and session/user correlation. A harness-agnostic installation needs an approval path independent of Hermes and agent-supplied claims, while allowing organizational policy to determine when human approval is required.

## Decision

1. The initial human approval path is an **independent authenticated Gate CLI** running locally as a human approver under a trusted OS identity/role.
2. The CLI renders the plan, scope, blast radius, verification plan, risk classification and risks from **authoritative daemon state**, never from agent-supplied text.
3. Approval produces a **structured receipt** bound to task ID, plan revision, plan digest, approval request ID, approver identity and policy decision version. The daemon verifies the receipt, trusted approver identity and freshness before use.
4. The daemon accepts approval only from a trusted, authenticated human channel. Agent text, adapter assertions, cached grants, auto-approval and silence are not approval.
5. **Human approval requirements are configurable by deterministic organizational policy.** Policy is daemon-owned/versioned and immutable to the agent. The policy determines whether a task/risk class/operation requires human approval, who is an eligible approver and the approval lifetime; the default is fail-closed (require approval when policy is missing/unknown). Lifecycle states and records are preserved; a policy that waives human approval must record the policy version and deterministic decision artifact instead of pretending human consent.
6. Harness-specific UI or messaging integrations may later submit the same receipt contract, but no harness is required for the initial approval path.
7. An approval of revision N does not authorize revision N+1. Any material plan change invalidates the previous approval; receipts are single-use and non-replayable.

## Consequences

- Initial installation requires the approver to have local access to the Gate CLI and a trusted OS identity.
- Approval storage, nonce/replay protection, policy configuration and freshness belong to the daemon.
- The CLI must never be controlled by, or run inside, the active agent process.
- Current Telegram/Hermes approval code is an adapter compatibility path, not the initial harness-agnostic source of truth.

## Acceptance tests

- Agent cannot approve itself or forge a receipt; adapter assertion is rejected.
- CLI approval succeeds only from an authenticated eligible approver for the exact task/revision/digest.
- Stale, expired, replayed, wrong-revision or denied approvals cannot authorize mutation.
- Organizational policy: missing/unknown policy requires approval; policy-required human approval cannot be bypassed by adapter/agent; policy-waived path records policy version/decision and remains auditable.
- Plan data rendered by CLI equals daemon authoritative data; agent-provided plan text is not trusted.

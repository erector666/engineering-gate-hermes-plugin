# ADR-0002: Transport and IPC

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

A separate daemon needs local communication for adapters, the Gate CLI, the execution worker and the verification worker. The channel must not expose the daemon to the network and must let the daemon authenticate the local OS caller. Agent requests remain untrusted even when they arrive through a valid adapter.

## Decision

1. Local installations use **Unix domain sockets** owned by the Gate service with controlled permissions. Adapters, approver CLI, execution worker and verification worker have distinct socket roles/permissions as applicable.
2. Every local peer is authenticated with **OS peer credentials** (e.g. Linux `SO_PEERCRED`) plus socket permissions. Caller identity and role derive from the OS, not from agent-supplied JSON.
3. The protocol is **versioned** and bounded. Messages carry protocol version, request ID, operation and structured payload. Unknown versions or excess payload sizes fail closed.
4. The daemon sends structured allow/block/approval-required/suspended decisions and reasons. Adapter, worker and reviewer messages are requests/observations, never authority.
5. No network listener is enabled by default. Future remote transport requires a separate security decision and explicit trust-boundary review.
6. The daemon independently verifies task, plan, scope, approval receipt, reviewer public-key binding, authorization receipt and lease state. A valid peer credential does not grant permission by itself.
7. Daemon authorization keys used to sign/authenticate daemon decisions are distinct from reviewer signing keys. The daemon trusts reviewer public keys through its registry (ADR-0001/0006).

## Consequences

- The daemon validates every field, bounds allocations and treats malformed/unsupported messages as denied.
- Adapter, CLI, workers and daemon have separate versioned packages and compatibility contracts.
- Local deployment is the initial supported mode; cross-host orchestration is explicitly out of scope.

## Acceptance tests

- Unauthorized UID/role cannot invoke privileged operations even with a valid socket path.
- Socket mode/group tests reject overly broad access and symlink/replacement attacks.
- Malformed, oversized, duplicate-field or wrong-version frames fail closed without state mutation.
- An adapter cannot claim another role, approver identity or worker identity from payload data.
- Reviewer public key and daemon authorization key trust paths cannot be confused or substituted.

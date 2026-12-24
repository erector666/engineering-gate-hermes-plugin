# ADR-0005: Mutation coverage and OS-backed restrictions

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

The current adapter supports only exact `write_file` arguments. Agent harnesses also have shell, patch/edit, process, MCP, API, database and deployment mutation paths. Local OS filesystem restrictions cannot protect remote resources; each class needs an explicit enforcement point.

## Decision

1. Mutation coverage is **default deny**. Any operation not explicitly classified as read-only or authorized by policy is a mutation and is denied until authorized.
2. **Explicitly separate local and remote enforcement:**
   - **Local filesystem:** OS-enforced read-only access for the agent/harness user to protected workspace; approved local mutations are applied only by the scoped execution worker (ADR-0010), not by the agent.
   - **Remote API / MCP / database / deployment:** OS filesystem permissions do not protect these resources. These operations require explicit remote connectors/gateways, per-operation policy, least-privilege credential brokering, normalized operation authorization and audit. No ambient credentials may be available to the agent for governed remote resources. If a remote enforcement point/capability is absent, the operation is denied.
3. Every harness adapter declares its capabilities and supported mutation surfaces in a manifest. Unknown or unlisted tools and argument shapes fail closed.
4. Shell/build/deploy commands are not execution operations of the Gate daemon. Where policy allows such execution, it must run through the appropriate isolated worker/connector; otherwise it is denied.
5. The daemon records the exact authorized operation, scope, target/resource, credential-reference and one-shot authorization; adapter/worker cannot widen scope.
6. If OS/remote enforcement cannot be established (permissions, worker isolation, identity, connector or policy), the installation/operation is invalid and mutations remain denied.
7. Existing Hermes `write_file`-only coverage is not general mutation coverage.

## Consequences

- Local conformance must prove OS read-only agent access and execution-worker-only writes.
- Remote conformance must prove no direct remote mutation path bypasses the connector/policy/credential broker.
- Adapter capability manifests and negative tests are required for all declared surfaces.
- No claim that Linux file permissions protect remote APIs/MCP/databases/deployments.

## Acceptance tests

- Local: agent UID cannot write protected workspace even with adapter disabled; execution worker can apply only an exact authorized mutation; ACL/ownership negative tests.
- Remote: with connector disabled, agent has no usable credentials/direct path and operation is denied; connector authorization binds exact target/resource/action; audit records it.
- Unlisted tool, argument shape, MCP tool, API endpoint, database write or deployment operation is denied by default.
- Shell/build mutation is denied unless routed through an explicitly authorized isolated worker; direct agent shell cannot mutate protected workspace.
- Capability-manifest mismatch blocks the adapter; no silent downgrade to allow.

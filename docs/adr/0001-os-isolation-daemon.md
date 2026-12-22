# ADR-0001: OS isolation, daemon separation and key ownership

- **Status:** Phase 0 decision accepted — architecture only; not implemented.
- **Date:** 2026-12-22

## Context

The current Hermes adapter runs inside the harness process and stores Gate state and approval sidecars in the Hermes profile directory. The active agent must be able to submit Gate requests, but it must not be able to manipulate Gate authority, state, decisions, signing keys or audit. Tool-level hooks alone do not protect those assets from the agent's OS user.

## Decision

1. The Gate runs as a **separate deterministic Python daemon** under a dedicated Linux user and a systemd service.
2. The daemon owns governance authority, policy, approvals, leases, audit and the trusted reviewer **public-key registry**. It **does not execute untrusted project code** (no builds, tests, shells or project scripts).
3. **Key separation:** reviewer private signing keys live only in the reviewer provider/service. The daemon never holds reviewer private keys. The daemon's own authorization keys are separate from reviewer signing keys; its registry stores reviewer public keys and trust/revocation metadata.
4. The harness/agent user has **OS-enforced read-only access** to the protected workspace. Local mutations are applied only through the **scoped execution worker** described in ADR-0010. The agent may submit requests and propose plans but cannot write protected paths, daemon state, keys, decisions or audit.
5. The harness adapter runs under the harness user and is a thin request/decision bridge. It is not a source of governance authority.
6. OS-backed restrictions are required so enforcement remains effective even when the adapter is disabled. The primary boundary is not a harness hook.
7. The daemon never passes its credentials, signing keys or governance state to execution, verification or reviewer workers.

## Consequences

- Installation needs explicit users, directories, systemd units, socket permissions, workspace ownership/ACL provisioning, worker identities and a credential-broker policy for remote operations.
- The agent user must not have direct write access to protected workspace paths.
- Current Hermes profile-local state and current in-process write/verification paths cannot remain authoritative.
- This is a larger deployment change than a plugin install and must be validated on a disposable host before promotion.
- Current implementation in the repository does **not** provide this separation (`README.md:48-50`, `adapters/hermes/__init__.py:39-58`).

## Acceptance tests

- Daemon runs under its dedicated UID/systemd unit and cannot be modified by the agent UID.
- Agent UID cannot read or write daemon state, reviewer registry, authorization keys, approvals or audit.
- With the adapter removed/disabled, the agent UID still cannot write protected workspace paths.
- Daemon performs no subprocess/project-code execution during normal governance operations.
- Reviewer private key is absent from daemon-owned storage; only reviewer public keys/trust records are present.

## Rejected alternatives

- In-process Hermes plugin with tool hooks only.
- Storing authority/state under the harness profile home.
- Putting reviewer private signing keys or project execution inside the governance daemon.

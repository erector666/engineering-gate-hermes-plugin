# W1 + W2 Windows authority and worker

## Architecture and trust boundary

This package adds a native Windows named-pipe authority and a separate local file worker. The authority authenticates pipe clients by impersonating the pipe caller and reading the kernel token. Role selection uses the AppContainer SID for AppContainer callers and the user SID otherwise. Request JSON never supplies a role or identity. The authority signs core execution permits with Ed25519; the worker verifies the signature, expiry, operation, workspace identity, target and content digest before a one-shot atomic file replacement.

The intended protected state ACL grants full access only to the authority SID and SYSTEM. The share directory exposes the public key read-only to the worker. The worker needs workspace write access and public key read access; it does not need authority private key or state access. The builder receives workspace read access and talks to the authority pipe. `provision.py` applies explicit SID ACEs through `icacls` and fails if that command fails. On the per-request worker pipe, the worker sends a random 256-bit client nonce. The authority reads the hello, then authenticates the connected client from its kernel token and requires `is_appcontainer` plus a SID listed in `worker_sids`. The worker verifies the authority's Ed25519 challenge against its pinned public key and configured authority SID before sending ready or accepting a job.

## Files and protocol

- `engineering_gate_windows/windows_ipc.py`: bounded, strict UTF-8 JSON pipe frames, explicit SDDL allow lists, remote-client rejection, and kernel token identity.
- `contracts.py`: exact request schemas and conservative POSIX-style relative target validation.
- `authority_service.py`: `health`, approver-only `permit.issue`, builder-only `execution.apply`, signed permit creation/verification and worker dispatch.
- `execution_worker.py`: worker caller authentication, signed permit checks, reparse/symlink and hardlink checks, same-directory exclusive temp write, fsync, replace and readback digest.
- `replay_ledger.py`: unique permit IDs, atomic reservation and restart reconciliation of `IN_PROGRESS` to `CONSUMED_UNCERTAIN`.
- `provision.py`: protected state/share ACL setup.
- `scripts/windows_w1_w2_proof.py`: native Windows disposable setup and evidence report entry point. It creates an `engineering-gate-w1w2-<nonce>` root under `%TEMP%`, copies a selected Python installation and this checkout’s `engineering-gate` package, creates builder/worker/intruder AppContainer profiles, and applies the state/share/workspace/runtime ACLs. Use `--python-runtime` to select a complete Python installation directory when `sys.prefix` is not suitable.

`permit.issue` accepts exactly `{task_id, plan_revision, plan_digest, workspace_identity, target, content, approval_consumption_kind, approval_consumption_artifact_id, policy_version, ttl_seconds}`. `execution.apply` accepts exactly `{permit, signature, target, content}`. `health` returns protocol version 1. The worker pipe uses exact version 1 messages: `worker.hello {type, version, client_nonce}`; `authority.challenge {type, version, pipe, client_nonce, authority_nonce, authority_sid, worker_sid}` plus an Ed25519 signature over canonical sorted-key compact UTF-8 JSON; `worker.ready {type, version, client_nonce, authority_nonce}`; and a signed `worker.apply {type, version, client_nonce, authority_nonce, permit, signature, target, content}` envelope. The response is exactly `worker.result {type, version, client_nonce, authority_nonce, permit_id, digest, ok, uncertain}`. Both endpoints reject bad signatures, nonce bindings, identities, permit IDs, digests, extra keys and missing keys. Frames are 4-byte big-endian lengths, at most 1 MiB, with duplicate JSON keys rejected.

## ACL matrix

| Resource | Authority | Builder | Worker | SYSTEM |
| --- | --- | --- | --- | --- |
| Authority state, config, private key, ledger, audit | Full | None | None | Full |
| Public key share | Full | None | Read | Full |
| Workspace | Configured | Read | Modify | Configured |
| Authority pipe | Connect by configured role SID | Connect | Optional oversight only | Configured |
| Worker pipe | Connect | None | Server | Configured |

The ACL helper takes SID strings such as `S-1-5-...`, not account display names. Correct service account isolation requires an administrator to install the SCM service under a dedicated identity and apply the state/share ACLs for that identity.

## Running and evidence

Use native Windows Python only. Example foreground commands (with actual configured SID values and pre-provisioned ACLs):

```powershell
python -m engineering_gate_windows.execution_worker --worker-pipe 'EngineeringGate.Worker' --workspace 'C:\eg\workspace' --public-key 'C:\eg\share\authority.pub' --replay-ledger 'C:\eg\worker\ledger.db' --allowed-authority-sid 'S-1-5-21-...'
python -m engineering_gate_windows.authority_service --foreground --config 'C:\eg\state\config.json' --state-dir 'C:\eg\state' --share-dir 'C:\eg\share' --authority-sid 'S-1-5-21-...' --pipe 'EngineeringGate.Authority'
python scripts\windows_w1_w2_proof.py --output "$env:TEMP\windows-w1-w2.json"
# Or select a full, copyable Python installation explicitly:
python scripts\windows_w1_w2_proof.py --python-runtime C:\Python314 --output "$env:TEMP\windows-w1-w2.json"
```

The harness is native-Windows-only and writes JSON; it returns nonzero unless every capability and cleanup step is verified. The report records AppContainer identity, integrity level, elevation and enabled admin-group state, the mutual-authenticated pipeline and response validation, worker-pipe intruder denial, builder role-spoof denial, replay behavior and cleanup.

On an elevated disposable Windows host, `--authority-mode scm` installs and starts `AuthorityService` as a real Windows service under LocalSystem (`S-1-5-18`) via pywin32, verifies the service process token and required state ACL isolation, runs the same worker pipeline through the service, and removes the service and disposable state in cleanup:

```powershell
python scripts\windows_w1_w2_proof.py --authority-mode scm --output evidence\windows-w1-w2\native-proof-github-actions.json
```

`.github/workflows/w1w2-windows-proof.yml` runs that SCM proof on a GitHub-hosted `windows-latest` disposable runner (admin). It uploads the raw JSON and does not deploy or use repository secrets. The workflow is the elevated-environment proof path; the local Windows user remains non-elevated and is not modified.

The local non-elevated run records `scm_elevation_limitation` and `verified_non_elevated`; the elevated runner records `scm_service_isolation` and `verified_scm_service`. No WSL dependency or WSL proof path is supported.

`evidence/windows-w1-w2/native-proof-local-non-elevated.json` is the raw native run from the local non-elevated Windows host. `evidence/windows-w1-w2/native-proof-github-actions.json` is the raw elevated SCM service run (GitHub Actions run 51649442224, source `2f8512912711bdc73143059d5c6f91885627cfdc`). `evidence/windows-w1-w2/raw-proof-linux-blocked.json` is the unavailable Linux-host boundary only and is not Windows proof.

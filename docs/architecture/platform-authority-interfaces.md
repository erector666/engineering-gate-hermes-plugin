# Shared authority platform interface extraction (W4 Option A)

This is the first portability slice: platform-dependent authority mechanics are
now described behind an explicit interface while governance semantics remain
portable.

## Identified platform-dependent components

- identity/role mapping: POSIX UID/GID vs Windows SID;
- protected state/key/workspace ownership and ACL validation;
- atomic private file creation and replacement;
- daemon/worker/verifier/reviewer IPC transport (Unix socket vs named pipe);
- lock implementation (`fcntl.flock` vs Windows file lock);
- service provisioning/startup and socket directory setup.

## Interface

`engineering_gate_platform.authority.AuthorityPlatform` defines:

- `current_identity()`
- `ensure_private_dir()` / `validate_private_dir()` / `validate_private_file()`
- `read_private_file()` / `create_private_file()` / `ensure_private_file()` / `replace_private_file()`
- `acquire_lock()` / `release_lock()`
- `listen()` / `connect()`
- `process_start_token()` / `process_is_alive()`
- `identity_from_actor()` / configured service identity checks
- `create_snapshot()` / `verify_snapshot()` / `material_workspace_digest()`
- `unittest_selectors()` / `workspace_lock()`
- `dispatch_execution()` / `dispatch_verification()`

`PosixAuthorityPlatform` wraps the existing proven Linux primitives without
changing their behavior. `WindowsAuthorityPlatform` reuses the W1-W3 named-pipe
primitive, checks native reparse points and private owner/DACL allow lists, and
uses Windows file locking. Its private-file/pipe/lock smoke test passes on
native Windows 11 with Python 3.14.

Actor identity is represented without duplicating governance logic: POSIX peers
use integer UIDs, while native Windows peers use kernel-authenticated SID
strings. Daemon role configuration, approval receipts, ownership assignment,
and cancellation payloads accept either form; all lifecycle, policy, approval,
review, verification, budget, and audit rules stay in the shared implementation.

The shared daemon IPC path also uses the platform interface: POSIX keeps the
existing owned Unix-socket listener with `SO_PEERCRED`, while Windows uses a
local-only named-pipe listener restricted by SID SDDL and authenticates the
client through `ImpersonateNamedPipeClient`. Framing, request validation,
operation permissions, and response semantics are shared unchanged.

Private filesystem validation and store initialization also conform on both
hosts: key files, state, approval/review/permit/operations databases, and
daemon directory setup use explicit platform primitives. POSIX keeps exact
UID/GID/mode checks and `O_NOFOLLOW`; Windows uses owner/DACL/reparse-point
validation and protected ACLs. Shared conformance exercises daemon
initialization on Linux and native Windows.

Runtime process identity is platform-neutral as well: the daemon gets a
process start token and liveness check from the selected backend (POSIX
`/proc` start ticks and `kill(pid, 0)`; Windows process creation time and
`STILL_ACTIVE`). Configured role actors are mapped to platform listener
identities, and a native Windows probe verifies the shared daemon can start,
serve authenticated health over its named pipe, and report running status.

Workspace identity capture in the governance core now works on both POSIX and
Windows: canonical absolute directory resolution, symlink/reparse rejection,
and stable directory device/inode identity are required without a POSIX-only
platform gate. Snapshot creation, verification, and material workspace
digesting also route through the platform interface: POSIX keeps its existing
mode-normalized snapshot implementation, while Windows uses the native W3
reparse-aware snapshot primitives.

The shared daemon now exposes optional `stop_event` and `ready_callback` hooks
for native service hosting without changing CLI behavior. A Windows SCM
service wrapper (`SharedAuthorityService`) can host the same `Daemon` with
configured `data_dir`, `socket_dir`, and service SID; graceful stop exits the
shared loop, closes the listener, and removes runtime metadata.

Execution dispatch is behind the same platform interface. POSIX keeps the
existing peer-UID-authenticated Unix-socket worker request. Windows speaks the
existing W2 signed worker handshake over a SID-restricted local named pipe,
verifies the worker's kernel AppContainer identity, and returns the same
`{ok, digest, uncertain}` result contract to the shared governance code.

Milestone reviewer transport is also platform-routed. POSIX retains its
peer-UID-checked Unix socket, while Windows uses a SID-restricted named pipe
and verifies the reviewer server process SID on the client side (and daemon
SID on the server side). Review requests, tool loops, signed evidence, and
failure handling remain shared. The reviewer service CLI accepts
`--daemon-sid` on Windows and validates its identity, backend and key files
through the platform private-file interface. Verification selector and frozen-bundle
resolution use the same platform adapter so Windows `python.exe -m unittest`
commands and reparse-point checks are accepted without weakening POSIX rules.

Verification dispatch uses the same platform boundary: POSIX keeps its
verifier UID socket and supervisor, while Windows grants the verifier read-only
ACL access to the immutable snapshot and launches the existing W3 AppContainer
worker under Job Object limits. Evidence is validated by the W3 supervisor and
mapped back to the shared verification report shape. Workspace execution is
serialized through platform file locks: POSIX `flock` and native Windows
locking on the runtime workspace lock file.

## Native Windows private-file ownership (elevated runner)

On an elevated Windows process, newly created files and directories are owned
by `BUILTIN\Administrators`, not by the process user SID. The authority
therefore routes first creation of private config/database files through
`ensure_private_file()` and explicitly applies the intended owner SID after
granting the private DACL. Windows private directories grant `(OI)(CI)F` to
the owner and SYSTEM so SQLite journal/WAL children inherit private access;
files keep non-inheritable `F`. `replace_private_file()` uses a random temp
sibling, fsync, private ACL/owner setup, then atomic replace.

The elevated GitHub Actions Windows conformance workflow runs:

```text
tests/w0_windows tests/windows_w1_w2 tests/platform tests/test_platform_neutral_actor_identity.py
```

Run `51716294764` (commit `aad6ff8`, 2026-12-25) passed on `windows-latest`
with **58 passed, 2 skipped** including `tests/windows_w1_w2`, and the same run
proved the shared authority lifecycle under the Windows SCM:

- `overall_status: verified_scm_service`
- `SharedAuthorityService` installed and started as LocalSystem (`S-1-5-18`)
- shared named-pipe health returned `ok: true`
- service stopped/deleted and disposable state cleaned up

The raw proof is in `evidence/windows-w4/scm-proof-github-actions.json`. The
full supported Linux regression at code commit `eae5d48` passed:
**572 passed, 0 failed, 7 skipped**.

W4 platform extraction, shared authority conformance, and native Windows
service lifecycle are verified. W5 packaging/operations, W6 end-to-end
conformance, and P2-P6 remain pending.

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
- `validate_private_dir()` / `validate_private_file()`
- `create_private_file()` / `replace_private_file()`
- `acquire_lock()` / `release_lock()`
- `listen()` / `connect()`

`PosixAuthorityPlatform` wraps the existing proven Linux primitives without
changing their behavior. The next slice will implement the Windows backend over
the existing W1-W3 AppContainer/ACL/named-pipe infrastructure and then point the
shared governance authority at the selected backend.

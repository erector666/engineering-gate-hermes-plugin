# Engineering Gate — Hermes Plugin (v4) + T5 Fail-Closed Daemon

A minimal, fail-closed **pre-tool-call mutation gate** for Hermes. It has two
parts that are intentionally small:

1. **`engineering-gate/` — the v4 plugin.** A pure-Python bridge that registers
   a single hook, `pre_tool_call`, and validates every mutation request
   (`write_file`, `patch`) before delegating the actual allow/deny decision to an
   injected adapter. Anything invalid, unauthorized, or missing fails **closed**
   (the tool is blocked). Read-only and unrelated tools pass through unchanged.

2. **`daemon/` + `cmd/` — the T5 service.** A fail-closed Unix-socket daemon
   that currently provides **transport and liveness only**: it answers `ping`
   and denies every other operation as `unauthorized`. There is no
   authorization logic yet — that is a future task.

There is deliberately **no** adversarial judge, no auto-judge invocation, no
file locks, no stuck-agent detector, no evidence tracker, and no on-disk plugin
state in this version.

## What the plugin does

| Tool | Behaviour |
| --- | --- |
| `write_file`, `patch` | Structurally validated, mapped to `WRITE_FILE` / `PATCH_FILE`, handed to the injected adapter. Any failure → `{"action": "block", ...}`. |
| everything else | Always allowed (`None`). |

The bridge (`engineering_gate/bridge.py`) uses only the Python standard
library, never spawns a child process, never touches the filesystem, and never
shells out. Its field bounds mirror the Go shim (`shim/`) so both agree on what
a well-formed mutation request is. With no adapter configured the bridge fails
closed on every mutation while still allowing read-only tools.

## What the daemon does (T5)

The daemon is the trusted authority process. In this milestone it:

- opens the state SQLite store (so a future authorization handler has it ready),
- listens on a Unix socket (`$HERMES_HOME/run/engineering-gate.sock`),
- answers `ping` with a bounded health payload,
- answers every other operation with
  `{"code": "unauthorized", "message": "... no authorization handler installed ..."}`.

**Known limitation:** until a future task installs a real authorization handler
into `daemon/server` (`Config.Handler`), every non-ping operation is rejected.
Do not treat the current daemon as an authorization gate — it is a fail-closed
transport with liveness only.

## Layout and paths

| Path | Purpose |
| --- | --- |
| `engineering-gate/` | v4 plugin source (`__init__.py`, `bridge.py`, `plugin.yaml`) |
| `daemon/` | Go module: `server`, `state` (SQLite), `protocol` |
| `cmd/engineering-gate-daemon/` | daemon `main` package |
| `shim/` | Go client library the bridge's bounds mirror (not yet linked) |
| `scripts/gate_doctor.py` | read-only Doctor |
| `scripts/engineering_gate_service.sh` | WSL-safe service wrapper |
| `setup.sh` | idempotent installer |

Runtime paths under `HERMES_HOME` (default `~/.hermes`):

| Path | Purpose |
| --- | --- |
| `plugins/engineering-gate/` | installed plugin |
| `bin/engineering-gate-daemon` | daemon binary |
| `bin/engineering_gate_service.sh` | service wrapper |
| `bin/gate_doctor.py` | Doctor |
| `run/engineering-gate.sock` | daemon socket |
| `run/engineering-gate.pid` | daemon PID file |
| `state/engineering-gate.db` | state SQLite database |
| `log/engineering-gate.log` | daemon log |

## Install

```bash
./setup.sh --hermes-home ~/.hermes
```

`setup.sh` is idempotent — running it a second time is a no-op success. It:

- copies/updates the plugin into `$HERMES_HOME/plugins/engineering-gate/`
  (flat, no nested duplication, bytecode stripped),
- builds the daemon binary from the repository root's `go.mod` into
  `$HERMES_HOME/bin/engineering-gate-daemon`,
- installs the service wrapper and Doctor into `$HERMES_HOME/bin/`,
- creates `run/`, `state/`, and `log/` directories,
- validates the plugin manifest declares `version: "4.0.0"` and the
  `pre_tool_call` hook,
- **never** creates or edits `$HERMES_HOME/config.yaml` or `$HERMES_HOME/.env`.

Useful options: `--hermes-home PATH`, `--repo-root PATH`, `--dry-run`. It
refuses empty, filesystem-root (`/`), and repository-root targets. If `go` is
not on `PATH` (or there is no root `go.mod`) the binary build is skipped with a
warning and the rest of the install proceeds.

After installing, enable the plugin by adding `engineering-gate` to
`plugins.enabled` in `$HERMES_HOME/config.yaml` yourself — the installer will
not do it for you.

## Build (manual)

```bash
cd <repo>
go build -o engineering-gate-daemon ./cmd/engineering-gate-daemon
```

Requires Go 1.18+ and the root `go.mod` (module
`github.com/erector666/engineering-gate-hermes-plugin`).

## Service lifecycle

```bash
$HERMES_HOME/bin/engineering_gate_service.sh start
$HERMES_HOME/bin/engineering_gate_service.sh status
$HERMES_HOME/bin/engineering_gate_service.sh stop
$HERMES_HOME/bin/engineering_gate_service.sh restart
```

The wrapper is WSL-safe: it runs the daemon under `setsid` with stdin from
`/dev/null` and output to the log file. `stop` kills only the recorded PID
**after** verifying that PID's command line names `engineering-gate-daemon`, so
it can never signal the Hermes gateway or an unrelated process. Configuration
is via environment variables (each also has a `$HERMES_HOME` default):

| Variable | Default |
| --- | --- |
| `HERMES_HOME` | `$HOME/.hermes` |
| `ENGINEERING_GATE_BIN` | `$HERMES_HOME/bin/engineering-gate-daemon` |
| `ENGINEERING_GATE_SOCKET` | `$HERMES_HOME/run/engineering-gate.sock` |
| `ENGINEERING_GATE_STATE_DB` | `$HERMES_HOME/state/engineering-gate.db` |
| `ENGINEERING_GATE_PIDFILE` | `$HERMES_HOME/run/engineering-gate.pid` |
| `ENGINEERING_GATE_LOGFILE` | `$HERMES_HOME/log/engineering-gate.log` |

## Ping

```bash
python3 - <<'PY'
import json, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("$HERMES_HOME/run/engineering-gate.sock")
s.sendall(json.dumps({"version": "1.0", "request_id": "1", "op": "ping"}).encode())
s.shutdown(socket.SHUT_WR)
print(s.recv(65536).decode())
PY
```

A healthy daemon returns `{"ok": true, "payload": {"status": "ok", "mode":
"fail-closed", ...}}`.

## Doctor

```bash
$HERMES_HOME/bin/gate_doctor.py --hermes-home ~/.hermes --json
```

The Doctor is strictly read-only and stdlib-only: it never edits config,
credentials, or environment; never starts/stops the daemon or gateway; and
never writes bytecode (sources are compiled and imported in memory). It checks:

1. `plugin.yaml` declares `version: "4.0.0"` and only the `pre_tool_call` hook,
2. the plugin and bridge compile and import and register exactly
   `pre_tool_call`,
3. the daemon binary is present and executable in the target (or repo) `bin/`,
4. the daemon responds to `ping` over its socket, if one is present.

Exit codes: `0` healthy, `1` unhealthy. A default-derived socket that is simply
absent is a **warning** (liveness is not required); an explicitly supplied
`--socket` that is missing or unreachable is a **failure**.

## Tests

```bash
python3 -m pytest tests/installer tests/service
```

Installer and service tests use real temp homes and real commands; they skip
(not fail) when the Go toolchain is unavailable, with a clear reason.

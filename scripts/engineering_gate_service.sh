#!/usr/bin/env bash
# Engineering Gate daemon service wrapper (WSL-friendly).
#
# Manages the engineering-gate-daemon lifecycle: start, stop, restart, status.
# It uses the daemon's Unix socket and a recorded PID file as its source of
# truth - never a TCP port. stop kills only the recorded daemon PID and never
# the Hermes gateway: before signalling, it verifies the PID's command line
# names engineering-gate-daemon.
#
# Configuration (environment variables):
#   HERMES_HOME               base dir (default: $HOME/.hermes)
#   ENGINEERING_GATE_BIN      daemon binary
#   ENGINEERING_GATE_SOCKET   unix socket path
#   ENGINEERING_GATE_STATE_DB state database path
#   ENGINEERING_GATE_PIDFILE  pid file path
#   ENGINEERING_GATE_LOGFILE  log file path
#
# Usage: engineering_gate_service.sh {start|stop|restart|status}

set -u

HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
BIN="${ENGINEERING_GATE_BIN:-$HERMES_HOME/bin/engineering-gate-daemon}"
SOCKET="${ENGINEERING_GATE_SOCKET:-$HERMES_HOME/run/engineering-gate.sock}"
DB="${ENGINEERING_GATE_STATE_DB:-$HERMES_HOME/state/engineering-gate.db}"
PIDFILE="${ENGINEERING_GATE_PIDFILE:-$HERMES_HOME/run/engineering-gate.pid}"
LOGFILE="${ENGINEERING_GATE_LOGFILE:-$HERMES_HOME/log/engineering-gate.log}"

usage() {
  echo "Usage: $0 {start|stop|restart|status}" >&2
  exit 2
}

# is_pid_alive PID - true if the process exists (kill -0 succeeds).
is_pid_alive() {
  [ -n "${1:-}" ] && kill -0 "$1" 2>/dev/null
}

# is_our_daemon PID - true if PID is alive and its command line names the
# engineering-gate daemon. This is what keeps us from ever signalling the
# Hermes gateway or an unrelated process that happened to reuse a PID.
is_our_daemon() {
  local pid="$1"
  local args=""
  is_pid_alive "$pid" || return 1
  args="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
  case "$args" in
    *engineering-gate-daemon*) return 0 ;;
    *) return 1 ;;
  esac
}

read_pid() {
  local pid=""
  if [ -r "$PIDFILE" ]; then
    pid="$(cat "$PIDFILE" 2>/dev/null)"
  fi
  printf '%s' "$pid"
}

cmd_start() {
  if [ ! -x "$BIN" ]; then
    echo "engineering_gate_service: daemon binary not found or not executable: $BIN" >&2
    return 1
  fi

  local pid=""
  pid="$(read_pid)"
  if [ -n "$pid" ]; then
    if is_our_daemon "$pid"; then
      echo "already running (pid $pid)"
      return 0
    elif is_pid_alive "$pid"; then
      echo "refusing to start: pidfile $PIDFILE names live pid $pid which is not engineering-gate-daemon" >&2
      return 1
    fi
    echo "removing stale pidfile (pid $pid no longer running)"
    rm -f "$PIDFILE"
  fi

  mkdir -p "$(dirname "$SOCKET")" "$(dirname "$DB")" "$(dirname "$PIDFILE")" "$(dirname "$LOGFILE")"

  # Run under setsid in its own session, stdin from /dev/null, output to the
  # log. The inner bash records its own PID (which becomes the daemon's PID
  # via exec) so the PID file is exact regardless of setsid's fork behaviour.
  setsid bash -c 'echo "$$" > "$1"; exec "$2" -socket "$3" -db "$4"' _ "$PIDFILE" "$BIN" "$SOCKET" "$DB" >>"$LOGFILE" 2>&1 </dev/null &

  local i
  for i in $(seq 1 100); do
    [ -S "$SOCKET" ] && break
    sleep 0.05
  done

  local newpid=""
  newpid="$(read_pid)"
  if [ -S "$SOCKET" ] && [ -n "$newpid" ] && is_our_daemon "$newpid"; then
    echo "started (pid $newpid)"
    return 0
  fi
  echo "start failed; see $LOGFILE" >&2
  return 1
}

cmd_stop() {
  local pid=""
  pid="$(read_pid)"
  if [ -z "$pid" ]; then
    echo "not running (no pidfile)"
    return 0
  fi
  if ! is_pid_alive "$pid"; then
    echo "not running (pid $pid gone); removing stale pidfile"
    rm -f "$PIDFILE"
    return 0
  fi
  if ! is_our_daemon "$pid"; then
    echo "refusing to stop: pid $pid is not engineering-gate-daemon" >&2
    return 1
  fi

  kill "$pid"
  local i
  for i in $(seq 1 100); do
    is_pid_alive "$pid" || break
    sleep 0.05
  done
  if is_pid_alive "$pid"; then
    kill -9 "$pid" 2>/dev/null || true
    sleep 0.1
  fi
  rm -f "$PIDFILE"
  echo "stopped (pid $pid)"
  return 0
}

cmd_status() {
  local pid=""
  pid="$(read_pid)"
  if [ -z "$pid" ]; then
    echo "stopped (no pidfile)"
    return 1
  fi
  if ! is_our_daemon "$pid"; then
    echo "stopped (pid $pid not running or not our daemon)"
    return 1
  fi
  if [ -S "$SOCKET" ]; then
    echo "running (pid $pid, socket $SOCKET)"
    return 0
  fi
  echo "starting (pid $pid alive but socket $SOCKET absent)"
  return 1
}

case "${1:-}" in
  start) cmd_start ;;
  stop) cmd_stop ;;
  restart)
    cmd_stop || exit $?
    cmd_start
    ;;
  status) cmd_status ;;
  *) usage ;;
esac

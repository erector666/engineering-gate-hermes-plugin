#!/usr/bin/env bash
# Engineering Gate T5 installer.
#
# Idempotently installs, into a Hermes home directory (the "target"):
#   * the engineering-gate plugin   -> $HERMES_HOME/plugins/engineering-gate/
#   * the fail-closed daemon binary -> $HERMES_HOME/bin/engineering-gate-daemon
#   * the service wrapper           -> $HERMES_HOME/bin/engineering_gate_service.sh
#   * the read-only Doctor          -> $HERMES_HOME/bin/gate_doctor.py
#   * run/state/log directories     -> $HERMES_HOME/{run,state,log}/
#
# It never creates or edits the target's config.yaml or .env.
#
# Usage:
#   setup.sh [--hermes-home PATH] [--repo-root PATH] [--dry-run]
#
# Defaults:
#   --hermes-home  $HERMES_HOME, else $HOME/.hermes
#   --repo-root    the directory that contains this script

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${REPO_ROOT:-$SCRIPT_DIR}"
HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
DRY_RUN=0

BINARY_NAME="engineering-gate-daemon"
PLUGIN_NAME="engineering-gate"

log()  { printf '%s\n' "$*"; }
info() { printf '[setup] %s\n' "$*"; }
die()  { printf '[setup] error: %s\n' "$*" >&2; exit 1; }

usage() {
  cat >&2 <<'USAGE_EOF'
Usage: setup.sh [--hermes-home PATH] [--repo-root PATH] [--dry-run]

Options:
  --hermes-home PATH   install target (a Hermes home directory)
  --repo-root PATH     repository checkout to install from
  --dry-run            print actions without performing them
USAGE_EOF
  exit 2
}

# --- argument parsing -------------------------------------------------------
while [ "$#" -gt 0 ]; do
  case "$1" in
    --hermes-home) [ "$#" -ge 2 ] || usage; HERMES_HOME="$2"; shift 2 ;;
    --repo-root)   [ "$#" -ge 2 ] || usage; REPO_ROOT="$2"; shift 2 ;;
    --dry-run)     DRY_RUN=1; shift ;;
    -h|--help)     usage ;;
    *)             printf 'setup.sh: unknown argument: %s\n' "$1" >&2; usage ;;
  esac
done

# --- normalize and validate paths ------------------------------------------
abs_path() {
  case "$1" in
    /*) printf '%s' "$1" ;;
    *)  printf '%s/%s' "$(pwd)" "$1" ;;
  esac
}
HERMES_HOME="$(abs_path "$HERMES_HOME")"
REPO_ROOT="$(abs_path "$REPO_ROOT")"

canonical_target_path() {
  local path="$1"
  local parent=""
  local base=""
  if [ -d "$path" ]; then
    ( cd "$path" && pwd -P )
    return
  fi
  while [ "${path%/}" != "$path" ] && [ "$path" != "/" ]; do
    path="${path%/}"
  done
  parent="$(dirname "$path")"
  base="$(basename "$path")"
  [ -n "$base" ] || die "empty install target"
  [ -d "$parent" ] || die "target parent is not a directory: $parent"
  printf '%s/%s' "$(cd "$parent" && pwd -P)" "$base"
}

[ -n "$HERMES_HOME" ] || die "empty --hermes-home target"
[ -n "$REPO_ROOT" ]    || die "empty --repo-root"
[ -d "$REPO_ROOT" ] || die "repo root is not a directory: $REPO_ROOT"
REPO_ROOT="$(cd "$REPO_ROOT" && pwd -P)"
HERMES_HOME="$(canonical_target_path "$HERMES_HOME")"
[ "$HERMES_HOME" != "/" ] || die "refusing to install to filesystem root '/'"
[ "$HERMES_HOME" != "$REPO_ROOT" ] || die "refusing to install into the repository root"
[ -f "$REPO_ROOT/$PLUGIN_NAME/plugin.yaml" ] || die "repo root missing $PLUGIN_NAME/plugin.yaml: $REPO_ROOT"

# --- steps ------------------------------------------------------------------
step_mkdirs() {
  info "creating target directories"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "  (dry-run) mkdir -p $HERMES_HOME/plugins $HERMES_HOME/bin $HERMES_HOME/run $HERMES_HOME/state $HERMES_HOME/log"
    return 0
  fi
  mkdir -p "$HERMES_HOME/plugins" "$HERMES_HOME/bin" "$HERMES_HOME/run" "$HERMES_HOME/state" "$HERMES_HOME/log"
}

step_install_plugin() {
  local src="$REPO_ROOT/$PLUGIN_NAME"
  local dst="$HERMES_HOME/plugins/$PLUGIN_NAME"
  info "installing plugin -> $dst"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "  (dry-run) cp -R $src/. $dst/ (then strip bytecode)"
    return 0
  fi
  mkdir -p "$dst"
  # Remove any prior nested duplication (a naive `cp -r src dst` could have
  # produced dst/engineering-gate/...); this keeps the copy flat and idempotent.
  rm -rf "$dst/$PLUGIN_NAME"
  cp -R "$src/." "$dst/"
  # Strip bytecode so the installed plugin is source-only.
  find "$dst" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
  find "$dst" -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete 2>/dev/null || true
  [ -f "$dst/plugin.yaml" ] || die "installed plugin.yaml missing: $dst/plugin.yaml"
}

step_build_daemon() {
  info "building daemon binary"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "  (dry-run) (cd $REPO_ROOT && go build -o $HERMES_HOME/bin/$BINARY_NAME ./cmd/engineering-gate-daemon)"
    return 0
  fi
  if [ ! -f "$REPO_ROOT/go.mod" ]; then
    log "  warning: no go.mod at repo root; skipping daemon build"
    return 0
  fi
  if ! command -v go >/dev/null 2>&1; then
    log "  warning: 'go' not found on PATH; skipping daemon build"
    return 0
  fi
  ( cd "$REPO_ROOT" && go build -o "$HERMES_HOME/bin/$BINARY_NAME" ./cmd/engineering-gate-daemon )
}

step_install_scripts() {
  local dst="$HERMES_HOME/bin"
  info "installing service wrapper and doctor -> $dst"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "  (dry-run) cp scripts/engineering_gate_service.sh scripts/gate_doctor.py -> $dst (chmod +x)"
    return 0
  fi
  cp "$REPO_ROOT/scripts/engineering_gate_service.sh" "$dst/engineering_gate_service.sh"
  cp "$REPO_ROOT/scripts/gate_doctor.py" "$dst/gate_doctor.py"
  chmod +x "$dst/engineering_gate_service.sh" "$dst/gate_doctor.py"
}

step_validate() {
  local m="$HERMES_HOME/plugins/$PLUGIN_NAME/plugin.yaml"
  info "validating plugin manifest"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "  (dry-run) validate $m declares version \"4.0.0\" and hook pre_tool_call"
    return 0
  fi
  if ! grep -Eq '^version:[[:space:]]*"4\.0\.0"[[:space:]]*$' "$m"; then
    die "plugin.yaml does not declare version \"4.0.0\""
  fi
  if ! grep -Eq '^[[:space:]]*-[[:space:]]*pre_tool_call[[:space:]]*$' "$m"; then
    die "plugin.yaml does not declare the pre_tool_call hook"
  fi
  log "  plugin.yaml: version 4.0.0, hook pre_tool_call"
}

# --- run --------------------------------------------------------------------
step_mkdirs
step_install_plugin
step_build_daemon
step_install_scripts
step_validate

if [ "$DRY_RUN" -eq 1 ]; then
  info "dry-run complete; no changes were made."
  exit 0
fi

info "installation complete."
printf '\nNext steps:\n'
printf '  1. Enable the plugin: add %s to plugins.enabled in %s\n' "'engineering-gate'" "$HERMES_HOME/config.yaml"
printf '     (this installer never edits config.yaml or .env)\n'
printf '  2. Start the fail-closed daemon:\n       %s/engineering_gate_service.sh start\n' "$HERMES_HOME/bin"
printf '  3. Check health:\n       %s/gate_doctor.py --hermes-home %s\n' "$HERMES_HOME/bin" "$HERMES_HOME"
printf '  4. Stop the daemon:\n       %s/engineering_gate_service.sh stop\n' "$HERMES_HOME/bin"

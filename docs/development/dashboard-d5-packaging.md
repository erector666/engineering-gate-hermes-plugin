# Dashboard D5 packaging (partial implementation)

Status: provisioning helpers, hardened optional systemd unit generation, and
`dashboard-provision` / `dashboard-health` packaging CLI commands implemented;
install/upgrade/rollback/uninstall option integration and end-to-end install
tests remain pending.

## Implemented

`engineering_gate_oversight_service.provision_dashboard` provides:

- `create_operator_registry(state_dir, registry_path, ...)`: creates a local
  dashboard operator credential and registry with only a SHA-256 token digest,
  mode 0600 registry and mode 0700 state directory. No demo data/read model is
  seeded.
- `dashboard_units(release, ...)`: generates optional separate
  `engineering-gate-dashboard-indexer.service` and
  `engineering-gate-dashboard-server.service` units. Both use
  `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`,
  loopback-only server binding and only the dashboard state directory writable.
- `dashboard_health(state_dir, registry_path)`: read-only checks for state
  directory permissions, registry validity and read model presence.
- `validate_dashboard_identity(user, group, forbidden_uids=())`: requires a
  dedicated non-root account with a dedicated primary group, non-login shell
  and no UID conflict with governance role UIDs.

The optional dashboard requires a dedicated OS identity. Provision it before
`dashboard-provision`, for example:

```sh
groupadd --system engineering-gate-dashboard
useradd --system --gid engineering-gate-dashboard --home-dir /nonexistent \
  --shell /usr/sbin/nologin engineering-gate-dashboard
```

`dashboard-provision` validates this identity and refuses root/missing/login
accounts or conflicting UIDs; it returns `dashboard_uid`/`dashboard_gid` so the
same UID can be added to daemon `oversight` config (`config_payload(...,
oversight_uids=(uid,))`).

The packaging CLI now exposes `dashboard-provision` and `dashboard-health`.
`dashboard-provision` resolves `prefix/current`, creates the local operator
registry (one plaintext token returned once, only its SHA-256 digest stored),
generates the two loopback units, records non-secret provisioning metadata in
`prefix/dashboard-config.json` (mode 0600), and with `--apply-system` installs
those units and reloads systemd without starting them or touching governance
stores. Subsequent `upgrade` and successful `rollback` operations regenerate
the dashboard units for the newly active release (and reload systemd when
`--apply-system` is used). `dashboard-health` performs the same read-only
checks and exits non-zero when the dashboard is not ready.

The dashboard remains optional and read-only: these helpers never touch
governance stores, never start a daemon dependency in the dashboard units, and
do not provide any approval/mutation IPC. `uninstall` removes the optional
dashboard systemd units alongside the governance units while preserving the
dashboard state directory and operator registry.

## Remaining release work

- Wire the validated dashboard UID through packaging `install`/`upgrade` CLI
  options into daemon `oversight_uids` configuration.
- Add disposable installation smoke test covering optional dashboard units and
  systemd reload/start behavior.
- Document browser access and token delivery in the unified install guide.

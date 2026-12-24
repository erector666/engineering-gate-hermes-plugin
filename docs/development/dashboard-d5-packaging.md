# Dashboard D5 packaging (partial implementation)

Status: provisioning helpers and hardened optional systemd unit generation;
packaging CLI/installer integration and end-to-end install tests remain pending.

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

The dashboard remains optional and read-only: these helpers never touch
governance stores, never start a daemon dependency in the dashboard units, and
do not provide any approval/mutation IPC.

## Remaining release work

- Connect helper calls to `engineering_gate_packaging` install/upgrade/
  rollback/uninstall and CLI options.
- Provision/validate a dedicated dashboard OS identity and oversight UID in
  daemon configuration.
- Add installer tests and a disposable installation smoke test.
- Document browser access and token delivery in the unified install guide.

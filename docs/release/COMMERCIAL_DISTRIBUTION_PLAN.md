# Engineering Gate: commercial release distribution plan

Status: release preparation. No public release, deployment, license change or
release tag is performed by this plan without explicit owner authorization.

## 1. Artifacts and reproducibility

Build from a clean, tagged candidate commit:

```bash
python3 scripts/build_release_artifacts.py --version 1.0.0 --output-dir dist
python3 scripts/verify_release_artifacts.py --manifest dist/release-manifest.json
```

The current artifact builder creates a source-only `git archive` tarball and
`release-manifest.json` containing source SHA, dirty-state refusal, component
manifests digest, package size and SHA-256, plus `RELEASE_NOTES.md`. Two builds
from the same commit must be byte-identical; this is checked by CI.

Release checklist:

- source tree clean at exact commit; source SHA recorded in manifest
- all 8 manifests load and entrypoints resolve to callable contracts
- archive extracted in a disposable directory and staged install validated
- SHA-256 published alongside artifact in release notes and download page
- signed/verified checksums stored in protected release record
- no secrets, customer data, live Hermes profiles or private reviewer keys in artifact

## 2. Customer installation, upgrade, rollback and uninstall

### Linux (systemd)

- Stage/install through `engineering_gate_packaging.installer.install(...)` or
  the packaged CLI with a dedicated prefix, data directory and socket directory.
- Provision dedicated non-login OS identities: daemon, execution worker,
  verification worker, reviewer, approver and builder. The builder workspace is
  worker-owned and read-only to the builder UID.
- Follow [controlled installation](INTERNAL_ALPHA_INSTALL.md) for identity
  provisioning, `health`/`diagnose`, authenticated approval CLI and optional
  dashboard provisioning.
- `upgrade` stages and verifies the new release, switches the release pointer and
  preserves protected data/config; `rollback` selects the previous release.
  Schema changes require protected backup/restore before rollback.
- `uninstall` removes release files/units but retains protected data, keys and
  audit state; purge is intentionally not implemented.

### Native Windows (no WSL)

- Run elevated PowerShell on Windows 11 / Server 2022+ with Python 3.13,
  `pywin32` and `cryptography` installed.
- Follow [native Windows installation](WINDOWS_INSTALL.md): SID-bound
  installer, SCM service identity (`LocalSystem` or `LocalService`), protected
  ACL bootstrap, named-pipe health, `diagnose`, `upgrade`, `rollback`,
  `backup`/`restore`/`audit-export` and retained-data `uninstall`.
- Use SID values, not display names; never run the service from a user shell.

### Reviewer and dashboard components

- Reviewer service requires its own private key and identity; do not place keys
  in daemon state or expose reviewer sockets publicly.
- Dashboard is optional, read-only and loopback-only; use a dedicated non-login
  identity and `dashboard-provision`/`dashboard-health`. Stopping the dashboard
  must not affect governance or approval. Do not expose it to the internet.

## 3. Commercial licensing options (recommendation; requires explicit approval)

1. **Open-core MIT core + commercial license for enterprise features/support**
   preserves trust and existing published MIT rights; sell commercial terms
   for warranties, indemnities, priority support, private/regulated deployments
   or enterprise-only modules. Clear directory/version boundaries required.
2. **Dual-license new versions**: MIT for community and a commercial license
   for proprietary redistribution; existing MIT-published code remains MIT.
3. **Hosted/managed service**: license the service terms separately; do not
   imply that hosted use changes the source license.

Do not change `LICENSE` or repository visibility without owner approval and
legal review. Include `THIRD_PARTY_NOTICES.md` and dependency license texts in
all customer distributions. See [licensing audit](../legal/LICENSING_AUDIT.md)
and [SBOM](../legal/SBOM.cdx.json).

## 4. Customer support and verification bundle

- Provide `release-manifest.json`, SHA-256 checksums, SBOM and third-party
  notices with every download.
- Document tested harness versions (Hermes 1.0.3, Claude Code 2.1.143) and
  declare other versions unsupported until tested.
- Provide a small disposable verification path before production rollout:
  install, `health`, `diagnose`, approval CLI pending check, authorized write,
  denied-write test and verification result review.
- Collect only redacted diagnostic JSON; never request private keys or customer
  workspace contents by default.

## 5. Free Agensi companion skill (customer acquisition)

A free companion skill may be distributed separately from the governance core
for onboarding and evaluation. It must:

- be a thin operator/agent guide only: locate the installed daemon, help draft
  `engineering-gate-daemon.json`, explain the exact task/plan/approval binding,
  and point users to the authenticated approval CLI;
- never implement or bypass governance authority, never create approval
  receipts/permits, never contain marketplace-specific logic inside
  `engineering-gate_core`, and never distribute private keys or credentials;
- remain optional: customers can install and run Engineering Gate without the
  skill, dashboard or any marketplace integration.

A draft skill bundle is provided at
[`commercial/agensi-companion-skill/SKILL.md`](../../commercial/agensi-companion-skill/SKILL.md).
Marketplace listing metadata/terms should be added outside the governance
repository only after owner approval.

## 6. Release boundaries

No deployment, publication, license change, visibility change or release tag is
authorized by this plan. Human approval remains mandatory before any release
operation.

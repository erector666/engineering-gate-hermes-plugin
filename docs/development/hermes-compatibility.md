# Hermes compatibility classification

## Supported and tested harnesses

Only the following harness versions are claimed as tested by the release
candidate:

- Hermes **1.0.3** reference source (`0d1146454c1f98757ec420f14ab480c29dc8367e`)
- Claude Code **2.1.143** with the daemon-backed MCP adapter

All supported suites are under `tests/` (including `tests/hermes_v103`,
`tests/phase4`–`tests/phase9`, and `tests/release_validation`).

## Hermes 0.21.4 — formally unsupported

**Hermes 0.21.4 is formally unsupported for this release.** Its historical
v0.21.4 compatibility tests have been separated from the supported regression
suite and now live under `legacy/hermes_v0214/`.

They are retained only as historical reference material. They:

- hardcode the unavailable external checkout path `/home/uss/.hermes/...`;
- require a separate legacy Hermes v0.21.4 source/interpreter that is not part
  of the supported deployment;
- are not collected by `pytest tests`;
- are not a release gate and must not be used for compatibility claims.

No new Hermes instance was installed to make the legacy tests execute.

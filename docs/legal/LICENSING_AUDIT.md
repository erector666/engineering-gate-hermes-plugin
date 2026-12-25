# Engineering Gate: licensing and provenance audit

Baseline reviewed: `c7f5c3fcccae7adea4f5a08b39d05fadce9f9d0d` (`main`)  
Audit date: 2026-12-25  
Scope: repository source, history, declared dependencies and distribution artifacts.

> This document is an engineering licensing inventory, not legal advice. Commercial
> licensing decisions should be reviewed by qualified counsel in the relevant
> jurisdiction before changing the repository license.

## 1. Authorship and ownership

- Repository history contains one human author identity: **Nikolcho Velkovski
  `<kango666@gmail.com>`** (also appearing in historical commits as `Nik` /
  `erector666`). No external human contributor identity was found.
- Development was performed by Nikolcho Velkovski with AI-agent assistance. AI
  agents acted as development tools; the repository does not include external
  contributor license grants or third-party source authorship notices.
- Before commercial distribution, the owner should retain evidence of human
  authorship/control and, if external contributors are ever accepted, require a
  DCO/CLA or equivalent contributor grant. AI-generated code copyrightability is
  jurisdiction-dependent and is not assumed by this audit.

## 2. Existing license and previously published functionality

- `LICENSE` has been the MIT License since the initial commit `278da4a`
  (2026-07-28, "Engineering Gate v3.1: Hermes plugin for pre-tool-call workflow
  enforcement"). No later license replacement was found in history.
- All code committed while the repository was public is previously published
  MIT-licensed functionality, including the legacy Hermes v0.21.4 code retained
  under `legacy/hermes_v0214/`, the phase implementation history, and existing
  release-candidate/archive tags. MIT permissions for those published versions
  cannot be revoked retroactively.
- Commercial redistribution of current MIT code is permitted provided the
  copyright notice and permission notice are retained in all copies or
  substantial portions. Private/enterprise editions must not imply that
  previously published MIT code is proprietary-only.

## 3. Imported, copied, vendored and generated code audit

- No git submodules, vendored third-party source trees, bundled wheels, shared
  libraries or copied third-party source headers were found.
- Repository code uses the Python standard library plus declared external
  packages. No third-party executable/source component is shipped inside the
  source release package.
- External harness integrations (Hermes 1.0.3 and Claude Code 2.1.143) are
  interoperability boundaries; their binaries/profiles are not redistributed by
  Engineering Gate. Their names and trademarks remain their owners' property.
- Evidence JSON, screenshots and logs under `evidence/` are generated test/build
  artifacts from this project, not imported third-party code.
- The legacy directory contains earlier project code, not an external vendored
  component; it remains subject to the repository's MIT license.

## 4. Dependency inventory and commercial obligations

Complete machine-readable inventory: [SBOM.cdx.json](SBOM.cdx.json).  
Customer-facing notices: [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).

| Component | Scope | License | Commercial redistribution obligation |
|---|---|---|---|
| `cryptography` (`>=46,<51`, tested 49.0.0) | Runtime direct | Apache-2.0 OR BSD-3-Clause | Include the chosen license text/notice; preserve copyright/attribution; Apache-2.0 includes patent terms if selected. |
| `cffi` (tested 2.0.0) | Runtime transitive via cryptography on CPython | MIT-0 | No attribution required for MIT-0; retain package license metadata where redistributed. |
| `pycparser` (tested 3.0) | Runtime transitive via cffi | BSD-3-Clause | Retain copyright notice, conditions and disclaimer in binary/source redistribution; do not endorse with author names. |
| `pywin32` (tested 312) | Runtime Windows only | PSF-2.0 | Include PSF license/notice if redistributed; document as Windows prerequisite. |
| `pytest` (tested 9.0.3) + `pluggy`, `iniconfig`, `packaging`, `Pygments` | Development/test only | MIT / Apache-2.0 OR BSD-2-Clause / BSD-2-Clause | Not required for runtime deployment; include notices only if test tools/wheels are redistributed. |

- No GPL/AGPL/SSPL or source-available copyleft dependency was identified in
  the runtime dependency set.
- Native Windows distribution also requires Python 3.11+ (PSF-2.0) and
  `pywin32`; Linux requires Python 3.11+ and `cryptography`. Customers normally
  obtain Python separately; if Engineering Gate bundles a Python runtime or
  wheels, include the corresponding license and notice files.
- The generated SBOM records tested versions and declared ranges. Re-run the
  inventory whenever dependency ranges or lock data change.

## 5. Recommended licensing strategy (requires owner approval)

1. **Keep the existing published code under MIT.** Preserve `LICENSE`, copyright
   notices and historical tags; do not attempt retroactive relicensing.
2. **Use an open-core / dual-license model for future commercial releases:** keep
   the standalone governance core and adapters MIT for trust/community adoption,
   while offering a separate commercial license for enterprise-only modules,
   support, warranties/indemnities or hosted distribution. Clearly mark any
   proprietary directory/version boundary.
3. **Do not change repository visibility or the license file** without explicit
   owner approval and legal review. If a proprietary edition is created, keep
   the MIT baseline and its third-party notices intact for all MIT-derived code.
4. **Add contributor terms before accepting external code** (DCO or CLA) and
   maintain a dependency license gate in CI.

## 6. Distribution checklist

- Ship `LICENSE`, `THIRD_PARTY_NOTICES.md`, `docs/legal/LICENSING_AUDIT.md` and
  the SBOM with source archives; include dependency license texts in binary
  installations.
- Preserve the `cryptography` dual-license choice in notices and ensure any
  bundled cryptography wheels include `LICENSE`, `LICENSE.APACHE` and
  `LICENSE.BSD`.
- Do not use third-party names (Hermes, Claude Code, Agensi, Python, PyPI) to
  imply endorsement.

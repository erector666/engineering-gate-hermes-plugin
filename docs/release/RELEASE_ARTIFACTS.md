# P6 release artifact preparation

`scripts/build_release_artifacts.py` builds a source-only release package from a
clean revision, validates all component manifests, and writes:

- `engineering-gate-<version>.tar.gz` — `git archive` of the exact revision
- `release-manifest.json` — source SHA, dirty flag, component versions, package
  size/SHA-256, and normalized packaging-manifest SHA-256
- `RELEASE_NOTES.md` — release framing and explicit authorization boundary

Run from the repository root:

```bash
python3 scripts/build_release_artifacts.py --version 1.0.0-rc.4 \
  --output-dir /tmp/eg-release-artifacts
```

A dirty tree is refused unless `--allow-dirty-for-tests` is supplied for local
validation. Building these artifacts is **gate preparation only**: it does not
merge to master, create/modify a release tag, deploy, or approve production.
The final P6 gate still requires the complete supported test suite, release
acceptance evidence, and explicit authorization for tagging.

Verify a built artifact and manifest before release review:

```bash
python3 scripts/verify_release_artifacts.py \
  --manifest /tmp/eg-release-artifacts/release-manifest.json
```

Verification checks manifest schema, commit existence, package size/SHA-256,
and that component versions match the current packaging manifests.

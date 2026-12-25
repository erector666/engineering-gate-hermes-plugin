#!/usr/bin/env python3
"""Build release source package, manifest and release notes for a clean revision.

This is packaging/gate preparation only: it does not tag, merge or deploy.
"""
from __future__ import annotations
import argparse, hashlib, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engineering-gate"))


def _sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--version", required=True)
    p.add_argument("--output-dir", required=True, type=Path)
    p.add_argument("--ref", default="HEAD")
    p.add_argument("--allow-dirty-for-tests", action="store_true")
    a = p.parse_args(argv)
    status = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True)
    dirty = bool(status.strip())
    if dirty and not a.allow_dirty_for_tests:
        raise SystemExit("working tree dirty; commit changes or use --allow-dirty-for-tests")
    sha = subprocess.check_output(["git", "rev-parse", a.ref], cwd=ROOT, text=True).strip()
    from engineering_gate_packaging.manifests import load_manifests
    manifests = load_manifests(ROOT / "packaging/manifests")
    components = {name: item["version"] for name, item in sorted(manifests.items())}
    a.output_dir.mkdir(parents=True, exist_ok=True)
    archive = a.output_dir / f"engineering-gate-{a.version}.tar.gz"
    subprocess.run(["git", "archive", "--format=tar.gz",
                    f"--prefix=engineering-gate-{a.version}/", a.ref,
                    "-o", str(archive)], cwd=ROOT, check=True)
    manifest = {
        "schema_version": 1,
        "release_version": a.version,
        "source_sha": sha,
        "source_dirty": dirty,
        "components": components,
        "package": {"path": archive.name, "bytes": archive.stat().st_size,
                    "sha256": _sha256(archive)},
        "packaging_manifests_sha256": hashlib.sha256(json.dumps(
            manifests, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
    }
    (a.output_dir / "release-manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    notes = f"""# Engineering Gate {a.version} release package

- Source commit: `{sha}`
- Working tree dirty at build: `{str(dirty).lower()}`
- Component versions: {", ".join(f"{name} {version}" for name, version in components.items())}
- Source package: `{archive.name}` (sha256 `{manifest['package']['sha256']}`)

This package is source-only release-gate preparation. No merge, deployment,
release tag, production approval or customer-data migration is implied by
building this artifact. See `docs/release/FINAL_RELEASE_CHECKLIST.md` and
`docs/release/SECURITY_LIMITATIONS.md` for the required authorization and known
limitations before any release action.
"""
    (a.output_dir / "RELEASE_NOTES.md").write_text(notes)
    print(json.dumps(manifest, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Verify a built source release package against its release manifest."""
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
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--package", type=Path)
    a = p.parse_args(argv)
    manifest_path = a.manifest.resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1:
        raise ValueError("unsupported release manifest schema")
    source_sha = manifest.get("source_sha")
    if not isinstance(source_sha, str) or len(source_sha) != 40:
        raise ValueError("invalid source SHA")
    subprocess.run(["git", "cat-file", "-e", source_sha + "^{commit}"], cwd=ROOT, check=True)
    package = a.package if a.package is not None else manifest_path.parent / manifest["package"]["path"]
    if not package.is_file():
        raise FileNotFoundError("release package missing")
    if package.stat().st_size != manifest["package"].get("bytes"):
        raise ValueError("release package size mismatch")
    if _sha256(package) != manifest["package"].get("sha256"):
        raise ValueError("release package SHA-256 mismatch")
    from engineering_gate_packaging.manifests import load_manifests
    components = {name: item["version"] for name, item in sorted(
        load_manifests(ROOT / "packaging/manifests").items())}
    if manifest.get("components") != components:
        raise ValueError("component version set does not match current manifests")
    result = {"ok": True, "release_version": manifest.get("release_version"),
              "source_sha": source_sha, "package": str(package),
              "package_sha256": manifest["package"]["sha256"]}
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_build_and_verify_release_artifacts(tmp_path):
    out = tmp_path / "artifacts"
    build = subprocess.run(
        [sys.executable, str(ROOT / "scripts/build_release_artifacts.py"),
         "--version", "test", "--output-dir", str(out), "--allow-dirty-for-tests"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    manifest = json.loads((out / "release-manifest.json").read_text())
    assert manifest["schema_version"] == 1 and isinstance(manifest["source_dirty"], bool)
    package = out / manifest["package"]["path"]
    assert package.is_file() and package.stat().st_size == manifest["package"]["bytes"]
    assert len(manifest["package"]["sha256"]) == 64
    verify = subprocess.run(
        [sys.executable, str(ROOT / "scripts/verify_release_artifacts.py"),
         "--manifest", str(out / "release-manifest.json")],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    assert json.loads(verify.stdout)["ok"] is True
    data = bytearray(package.read_bytes())
    data[0] ^= 0xFF
    package.write_bytes(bytes(data))
    bad = subprocess.run(
        [sys.executable, str(ROOT / "scripts/verify_release_artifacts.py"),
         "--manifest", str(out / "release-manifest.json")],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert bad.returncode != 0 and "SHA-256" in bad.stderr

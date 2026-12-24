import json
from pathlib import Path

import pytest

from engineering_gate_platform.capabilities import (
    REQUIRED_CAPABILITIES,
    CapabilityEvidence,
    PlatformSelectionError,
    PlatformStatus,
    select_enforcement,
)


def verified():
    return PlatformStatus({name: CapabilityEvidence(name, "verified", "observed", (f"probe:{name}",))
                           for name in REQUIRED_CAPABILITIES})


def test_selects_enforce_only_after_independent_evidence():
    assert select_enforcement(verified()) == "ENFORCE"
    items = dict(verified().capabilities)
    items["authenticated_ipc"] = CapabilityEvidence("authenticated_ipc", "verified", "", ())
    with pytest.raises(PlatformSelectionError, match="authenticated_ipc"):
        select_enforcement(PlatformStatus(items))


@pytest.mark.parametrize("status", ["failed", "unavailable", "unknown"])
def test_nonverified_status_fails_closed(status):
    items = dict(verified().capabilities)
    items["job_resource_limits"] = CapabilityEvidence("job_resource_limits", status, "no proof", ("x",))
    with pytest.raises(PlatformSelectionError):
        select_enforcement(PlatformStatus(items))


def test_proof_json_contract_rejects_missing_or_failed_capabilities(tmp_path):
    proof = {"overall_status": "verified", "capabilities": {
        name: {"status": "verified", "evidence": [name]} for name in REQUIRED_CAPABILITIES
    }}
    path = tmp_path / "proof.json"
    path.write_text(json.dumps(proof), encoding="utf-8")
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert set(loaded["capabilities"]) == set(REQUIRED_CAPABILITIES)
    evidence = [CapabilityEvidence(n, v["status"], "JSON proof", tuple(v["evidence"]))
                for n, v in loaded["capabilities"].items()]
    assert select_enforcement(evidence) == "ENFORCE"
    loaded["capabilities"].pop("service_state_acl")
    evidence = [CapabilityEvidence(n, v["status"], "JSON proof", tuple(v["evidence"]))
                for n, v in loaded["capabilities"].items()]
    with pytest.raises(PlatformSelectionError, match="service_state_acl"):
        select_enforcement(evidence)


def test_report_envelope_has_evidence_and_cleanup_contract():
    from pathlib import Path
    source = Path(__file__).parents[2] / "scripts" / "windows_w0_platform_proof.py"
    text = source.read_text(encoding="utf-8")
    assert '"schema":"engineering-gate.w0-platform-proof.v1"' in text
    assert '"cleanup"' in text
    for field in ("identity_observations", "acl_observations", "ipc_observations", "job_observations"):
        assert field in text
    for name in REQUIRED_CAPABILITIES:
        assert name in text


def test_non_windows_invocation_fails_closed_without_creating_fixture(tmp_path):
    import os
    import subprocess
    import sys
    if os.name == "nt":
        pytest.skip("Linux refusal behavior is only applicable off Windows")
    root = tmp_path / "not-created"
    output = tmp_path / "proof.json"
    env = dict(os.environ)
    env["TMPDIR"] = str(root)
    proc = subprocess.run([sys.executable, "scripts/windows_w0_platform_proof.py", "--output", str(output)],
                          capture_output=True, text=True, env=env)
    assert proc.returncode != 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["overall_status"] == "failed"
    assert "Windows Python" in data["error"]
    assert not root.exists()

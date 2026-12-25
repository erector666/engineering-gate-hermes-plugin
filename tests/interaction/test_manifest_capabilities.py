import json
from pathlib import Path

import pytest

from engineering_gate_interaction.contract import ClaudeCodeInterventionAdapter, HermesInterventionAdapter
from engineering_gate_packaging.manifests import load_manifests

MANIFESTS = Path(__file__).resolve().parents[2] / "packaging/manifests"


def test_adapter_manifests_declare_intervention_capabilities_matching_contract():
    manifests = load_manifests(MANIFESTS)
    hermes = manifests["hermes-adapter"]["capabilities"]["intervention"]
    claude = manifests["claude-code-adapter"]["capabilities"]["intervention"]
    assert sorted(HermesInterventionAdapter.native_kinds) == hermes["native_kinds"] == ["approval"]
    assert hermes["fallback_command"] is True
    assert set(hermes["display_fields"]) == {
        "task_id", "plan_revision", "plan_digest", "request_id", "expires_at"
    }
    assert sorted(ClaudeCodeInterventionAdapter.native_kinds) == claude["native_kinds"] == []
    assert claude["fallback_command"] is True and claude["display_fields"] == []


def test_manifest_rejects_unsupported_intervention_claim(tmp_path):
    for path in MANIFESTS.glob("*.json"):
        data = json.loads(path.read_text())
        if data["component"] == "hermes-adapter":
            data["capabilities"]["intervention"]["native_kinds"].append("blocked")
        (tmp_path / path.name).write_text(json.dumps(data))
    with pytest.raises(ValueError, match="intervention|Hermes adapter"):
        load_manifests(tmp_path)

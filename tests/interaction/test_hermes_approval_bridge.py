"""Hermes has no native approval bridge; intervention uses daemon CLI fallback."""
from engineering_gate_interaction.contract import HermesInterventionAdapter


def test_hermes_declares_fallback_only_intervention():
    adapter = HermesInterventionAdapter()
    assert adapter.native_kinds == frozenset()

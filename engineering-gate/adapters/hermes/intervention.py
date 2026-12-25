"""Hermes intervention capabilities: trusted daemon CLI fallback only."""
from engineering_gate_interaction.contract import HermesInterventionAdapter


def make_hermes_intervention_adapter():
    return HermesInterventionAdapter()


__all__ = ["make_hermes_intervention_adapter"]

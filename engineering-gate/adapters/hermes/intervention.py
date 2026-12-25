"""Hermes intervention capabilities: trusted daemon CLI fallback only."""
try:
    from engineering_gate_interaction.contract import HermesInterventionAdapter
except ImportError:
    if __package__ and __package__.startswith("hermes_plugins."):
        from ...engineering_gate_interaction.contract import HermesInterventionAdapter
    else:
        raise


def make_hermes_intervention_adapter():
    return HermesInterventionAdapter()


__all__ = ["make_hermes_intervention_adapter"]

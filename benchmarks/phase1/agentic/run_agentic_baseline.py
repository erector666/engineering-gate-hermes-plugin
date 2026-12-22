#!/usr/bin/env python3
"""Controlled Phase 1 agentic baseline entry point.

This runner intentionally performs a fail-closed preflight instead of faking
agentic results. It requires the pinned Hermes integration, real builder and
reviewer model configuration, and an independent evaluator. Execution hooks
for the actual Hermes task harness are intentionally not implemented in this
Phase 1 remediation; the runner reports an explicit blocked result until the
controlled agentic environment is restored.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def run(config_path: Path) -> dict:
    config = json.loads(config_path.read_text())
    integration = config.get("hermes_integration", {})
    source_root = Path(integration.get("source_root", ""))
    python_path = Path(integration.get("python", ""))
    model_config = config.get("model_configuration", {})
    missing = []
    if not source_root.is_dir():
        missing.append("pinned Hermes source_root")
    if not python_path.exists():
        missing.append("Hermes python")
    for key in ("builder", "reviewer"):
        entry = model_config.get(key) or {}
        if not entry.get("provider") or not entry.get("model") or entry.get("model") == "configured":
            missing.append(f"real {key} model configuration")
    if int(config.get("trials", 0)) < 3:
        missing.append("repeated trials >= 3")
    if missing:
        return {
            "benchmark_id": config.get("benchmark_id"),
            "benchmark_type": config.get("benchmark_type"),
            "status": "blocked",
            "reason": "required controlled agentic environment/models unavailable or incomplete",
            "missing": missing,
            "metrics": None,
            "tasks": [],
            "notes": "No fake/offline-substituted metrics are emitted.",
        }
    return {
        "benchmark_id": config.get("benchmark_id"),
        "benchmark_type": config.get("benchmark_type"),
        "status": "blocked",
        "reason": "agentic task harness execution not enabled in Phase 1 remediation",
        "missing": [],
        "metrics": None,
        "tasks": [],
        "notes": "Preflight passed but no real builder/reviewer task execution interface is configured.",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=Path(__file__).with_name("agentic_config.json"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = run(args.config)
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(encoded)
    print(encoded)
    if result.get("status") != "completed":
        raise SystemExit(2)


if __name__ == "__main__":
    main()

"""Native Windows packaging for the shared authority service."""

from .installer import diagnose, health, install, uninstall

__all__ = ["install", "uninstall", "health", "diagnose"]

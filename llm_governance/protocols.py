"""Protocols for governance policies."""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class RedactablePolicy(Protocol):
    """Policy that can redact sensitive content from text."""

    def redact(self, text: str) -> str:
        """Return *text* with sensitive content removed/replaced."""
        ...

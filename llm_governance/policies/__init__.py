"""Base policy interface."""

from __future__ import annotations

from abc import ABC, abstractmethod

from llm_governance.models import GovernanceRequest, PolicyResult


class BasePolicy(ABC):
    """Abstract base class for governance policies."""

    def __init__(self, name: str, enabled: bool = True):
        self.name = name
        self.enabled = enabled

    @abstractmethod
    def evaluate(self, request: GovernanceRequest) -> PolicyResult:
        """Evaluate the policy against a request."""

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(name={self.name!r}, enabled={self.enabled})"

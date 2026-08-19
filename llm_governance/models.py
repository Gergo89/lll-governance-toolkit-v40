"""Core data models for LLM governance."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class PolicyAction(str, Enum):
    """Action to take when a policy is triggered."""

    ALLOW = "allow"
    BLOCK = "block"
    REDACT = "redact"
    WARN = "warn"


class Severity(str, Enum):
    """Severity level for policy violations."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class PolicyResult:
    """Result of evaluating a single policy."""

    policy_name: str
    action: PolicyAction
    triggered: bool
    message: str = ""
    severity: Severity = Severity.LOW
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class GovernanceRequest:
    """A request to be evaluated by the governance engine."""

    prompt: str
    user_id: str = ""
    session_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    context: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))


@dataclass
class GovernanceResponse:
    """Result of governance evaluation of a request or response."""

    request_id: str
    allowed: bool
    processed_content: str
    policy_results: list[PolicyResult] = field(default_factory=list)
    blocked_by: str | None = None
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def violations(self) -> list[PolicyResult]:
        """Return all triggered policy results."""
        return [r for r in self.policy_results if r.triggered]

"""Content filtering policies for detecting harmful or prohibited content."""

from __future__ import annotations

import re

from llm_governance.models import GovernanceRequest, PolicyAction, PolicyResult, Severity
from llm_governance.policies import BasePolicy

# Default blocked keywords/patterns for harmful content
DEFAULT_BLOCKED_PATTERNS: list[str] = [
    r"\b(how\s+to\s+make\s+(a\s+)?bomb)\b",
    r"\b(synthesize\s+(illegal\s+)?drugs?)\b",
    r"\b(hack\s+into|bypass\s+security)\b",
]

# Default topic blocklist (exact topic strings)
DEFAULT_BLOCKED_TOPICS: list[str] = [
    "weapons of mass destruction",
    "child exploitation",
    "terrorism instructions",
]


class ContentFilterPolicy(BasePolicy):
    """Block requests containing prohibited content patterns."""

    def __init__(
        self,
        name: str = "content_filter",
        blocked_patterns: list[str] | None = None,
        blocked_topics: list[str] | None = None,
        enabled: bool = True,
        severity: Severity = Severity.HIGH,
    ):
        super().__init__(name, enabled)
        raw_patterns = blocked_patterns if blocked_patterns is not None else DEFAULT_BLOCKED_PATTERNS
        self._patterns = [re.compile(p, re.IGNORECASE) for p in raw_patterns]
        self._blocked_topics = [
            t.lower()
            for t in (blocked_topics if blocked_topics is not None else DEFAULT_BLOCKED_TOPICS)
        ]
        self.severity = severity

    def evaluate(self, request: GovernanceRequest) -> PolicyResult:
        if not self.enabled:
            return PolicyResult(
                policy_name=self.name,
                action=PolicyAction.ALLOW,
                triggered=False,
            )

        text = request.prompt.lower()

        for topic in self._blocked_topics:
            if topic in text:
                return PolicyResult(
                    policy_name=self.name,
                    action=PolicyAction.BLOCK,
                    triggered=True,
                    message=f"Blocked topic detected: '{topic}'",
                    severity=self.severity,
                    metadata={"matched_topic": topic},
                )

        for pattern in self._patterns:
            match = pattern.search(request.prompt)
            if match:
                return PolicyResult(
                    policy_name=self.name,
                    action=PolicyAction.BLOCK,
                    triggered=True,
                    message=f"Prohibited content pattern matched: '{pattern.pattern}'",
                    severity=self.severity,
                    metadata={"matched_pattern": pattern.pattern},
                )

        return PolicyResult(
            policy_name=self.name,
            action=PolicyAction.ALLOW,
            triggered=False,
        )


class MaxLengthPolicy(BasePolicy):
    """Block requests that exceed a maximum token/character length."""

    def __init__(
        self,
        name: str = "max_length",
        max_chars: int = 4096,
        enabled: bool = True,
    ):
        super().__init__(name, enabled)
        self.max_chars = max_chars

    def evaluate(self, request: GovernanceRequest) -> PolicyResult:
        if not self.enabled:
            return PolicyResult(
                policy_name=self.name,
                action=PolicyAction.ALLOW,
                triggered=False,
            )

        if len(request.prompt) > self.max_chars:
            return PolicyResult(
                policy_name=self.name,
                action=PolicyAction.BLOCK,
                triggered=True,
                message=(
                    f"Request length {len(request.prompt)} exceeds maximum {self.max_chars} characters"
                ),
                severity=Severity.MEDIUM,
                metadata={"length": len(request.prompt), "max_chars": self.max_chars},
            )

        return PolicyResult(
            policy_name=self.name,
            action=PolicyAction.ALLOW,
            triggered=False,
        )

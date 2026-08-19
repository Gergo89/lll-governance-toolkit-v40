"""PII (Personally Identifiable Information) detection and redaction."""

from __future__ import annotations

import re
from dataclasses import dataclass

from llm_governance.models import GovernanceRequest, PolicyAction, PolicyResult, Severity
from llm_governance.policies import BasePolicy

# Common PII patterns
_PII_PATTERNS: dict[str, str] = {
    "email": r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
    "phone_us": r"\b(\+1[\s\-]?)?(\(?\d{3}\)?[\s\-]?)?\d{3}[\s\-]?\d{4}\b",
    "ssn": r"\b\d{3}[- ]?\d{2}[- ]?\d{4}\b",
    "credit_card": r"\b(?:\d[ \-]?){13,16}\b",
    "ip_address": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
}


@dataclass
class PIIMatch:
    """A detected PII instance."""

    pii_type: str
    value: str
    start: int
    end: int


class PIIDetector:
    """Detects PII patterns in text."""

    def __init__(self, patterns: dict[str, str] | None = None):
        raw = patterns if patterns is not None else _PII_PATTERNS
        self._patterns = {name: re.compile(pat) for name, pat in raw.items()}

    def detect(self, text: str) -> list[PIIMatch]:
        """Return all PII matches found in text."""
        matches: list[PIIMatch] = []
        for pii_type, pattern in self._patterns.items():
            for m in pattern.finditer(text):
                matches.append(PIIMatch(pii_type=pii_type, value=m.group(), start=m.start(), end=m.end()))
        return matches

    def redact(self, text: str, placeholder: str = "[REDACTED]") -> tuple[str, list[PIIMatch]]:
        """Redact all detected PII from text, returning redacted text and matches."""
        matches = self.detect(text)
        if not matches:
            return text, []

        # Sort by start position descending to safely replace without offset drift
        sorted_matches = sorted(matches, key=lambda m: m.start, reverse=True)
        result = text
        for match in sorted_matches:
            result = result[: match.start] + placeholder + result[match.end :]
        return result, matches


class PIIRedactionPolicy(BasePolicy):
    """Redact PII from requests before passing to the LLM."""

    def __init__(
        self,
        name: str = "pii_redaction",
        enabled: bool = True,
        patterns: dict[str, str] | None = None,
        action: PolicyAction = PolicyAction.REDACT,
        severity: Severity = Severity.HIGH,
    ):
        super().__init__(name, enabled)
        self._detector = PIIDetector(patterns)
        self._action = action
        self.severity = severity

    def evaluate(self, request: GovernanceRequest) -> PolicyResult:
        if not self.enabled:
            return PolicyResult(
                policy_name=self.name,
                action=PolicyAction.ALLOW,
                triggered=False,
            )

        matches = self._detector.detect(request.prompt)
        if not matches:
            return PolicyResult(
                policy_name=self.name,
                action=PolicyAction.ALLOW,
                triggered=False,
            )

        types_found = list({m.pii_type for m in matches})
        return PolicyResult(
            policy_name=self.name,
            action=self._action,
            triggered=True,
            message=f"PII detected: {', '.join(types_found)}",
            severity=self.severity,
            metadata={"pii_types": types_found, "match_count": len(matches)},
        )

    def redact(self, text: str) -> str:
        """Return text with all PII redacted."""
        redacted, _ = self._detector.redact(text)
        return redacted

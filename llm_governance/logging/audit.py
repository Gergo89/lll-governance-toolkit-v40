"""Audit logging for LLM governance."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from llm_governance.models import GovernanceRequest, GovernanceResponse


class AuditLogger:
    """Logs governance decisions for audit and compliance purposes."""

    def __init__(self, log_level: int = logging.INFO, logger_name: str = "llm_governance.audit"):
        self._logger = logging.getLogger(logger_name)
        self._log_level = log_level
        self._entries: list[dict[str, Any]] = []

    def log(self, request: GovernanceRequest, response: GovernanceResponse) -> None:
        """Record a governance decision."""
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "request_id": request.request_id,
            "session_id": request.session_id,
            "user_id": request.user_id,
            "allowed": response.allowed,
            "blocked_by": response.blocked_by,
            "warnings": response.warnings,
            "violations": [
                {
                    "policy": v.policy_name,
                    "action": v.action.value,
                    "severity": v.severity.value,
                    "message": v.message,
                }
                for v in response.violations
            ],
        }
        self._entries.append(entry)
        self._logger.log(self._log_level, json.dumps(entry))

    @property
    def entries(self) -> list[dict[str, Any]]:
        """Return all recorded audit entries."""
        return list(self._entries)

    def clear(self) -> None:
        """Clear recorded entries (useful in tests)."""
        self._entries.clear()

"""Core governance engine."""

from __future__ import annotations

from llm_governance.logging.audit import AuditLogger
from llm_governance.models import (
    GovernanceRequest,
    GovernanceResponse,
    PolicyAction,
    PolicyResult,
)
from llm_governance.policies import BasePolicy
from llm_governance.protocols import RedactablePolicy


class GovernanceEngine:
    """
    Central engine that evaluates a sequence of governance policies
    against each LLM request.

    Usage::

        engine = GovernanceEngine()
        engine.add_policy(ContentFilterPolicy())
        engine.add_policy(PIIRedactionPolicy())
        engine.add_policy(RateLimitPolicy(max_requests=5, window_seconds=60))

        response = engine.evaluate(GovernanceRequest(prompt="Hello world", user_id="u1"))
        if response.allowed:
            # send response.processed_content to LLM
            ...
    """

    def __init__(self, audit_logger: AuditLogger | None = None):
        self._policies: list[BasePolicy] = []
        self._audit_logger = audit_logger

    def add_policy(self, policy: BasePolicy) -> "GovernanceEngine":
        """Register a policy. Returns self for chaining."""
        self._policies.append(policy)
        return self

    def remove_policy(self, name: str) -> None:
        """Remove a policy by name."""
        self._policies = [p for p in self._policies if p.name != name]

    @property
    def policies(self) -> list[BasePolicy]:
        return list(self._policies)

    def evaluate(self, request: GovernanceRequest) -> GovernanceResponse:
        """
        Run all enabled policies against *request*.

        - If any policy returns BLOCK, the request is immediately blocked.
        - If any policy returns REDACT, the prompt is redacted in place.
        - WARN policies add a warning but do not block.
        """
        results: list[PolicyResult] = []
        warnings: list[str] = []
        processed_content = request.prompt

        for policy in self._policies:
            if not policy.enabled:
                continue

            result = policy.evaluate(request)
            results.append(result)

            if not result.triggered:
                continue

            if result.action == PolicyAction.BLOCK:
                response = GovernanceResponse(
                    request_id=request.request_id,
                    allowed=False,
                    processed_content="",
                    policy_results=results,
                    blocked_by=policy.name,
                    warnings=warnings,
                )
                if self._audit_logger:
                    self._audit_logger.log(request, response)
                return response

            if result.action == PolicyAction.REDACT and isinstance(policy, RedactablePolicy):
                processed_content = policy.redact(processed_content)

            if result.action == PolicyAction.WARN:
                warnings.append(result.message)

        response = GovernanceResponse(
            request_id=request.request_id,
            allowed=True,
            processed_content=processed_content,
            policy_results=results,
            warnings=warnings,
        )
        if self._audit_logger:
            self._audit_logger.log(request, response)
        return response

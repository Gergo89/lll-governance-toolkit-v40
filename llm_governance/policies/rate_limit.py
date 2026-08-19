"""Rate limiting policy."""

from __future__ import annotations

import time
from collections import deque

from llm_governance.models import GovernanceRequest, PolicyAction, PolicyResult, Severity
from llm_governance.policies import BasePolicy


class RateLimitPolicy(BasePolicy):
    """Enforce per-user request rate limits using a sliding window."""

    def __init__(
        self,
        name: str = "rate_limit",
        max_requests: int = 10,
        window_seconds: int = 60,
        enabled: bool = True,
    ):
        super().__init__(name, enabled)
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        # user_id -> deque of timestamps
        self._windows: dict[str, deque[float]] = {}

    def evaluate(self, request: GovernanceRequest) -> PolicyResult:
        if not self.enabled:
            return PolicyResult(
                policy_name=self.name,
                action=PolicyAction.ALLOW,
                triggered=False,
            )

        user_id = request.user_id or "_anonymous_"
        now = time.time()
        window_start = now - self.window_seconds

        if user_id not in self._windows:
            self._windows[user_id] = deque()

        timestamps = self._windows[user_id]

        # Evict expired timestamps
        while timestamps and timestamps[0] < window_start:
            timestamps.popleft()

        if len(timestamps) >= self.max_requests:
            oldest = timestamps[0]
            retry_after = int(self.window_seconds - (now - oldest)) + 1
            return PolicyResult(
                policy_name=self.name,
                action=PolicyAction.BLOCK,
                triggered=True,
                message=(
                    f"Rate limit exceeded for user '{user_id}': "
                    f"{self.max_requests} requests per {self.window_seconds}s"
                ),
                severity=Severity.MEDIUM,
                metadata={
                    "user_id": user_id,
                    "requests_in_window": len(timestamps),
                    "retry_after_seconds": retry_after,
                },
            )

        timestamps.append(now)
        return PolicyResult(
            policy_name=self.name,
            action=PolicyAction.ALLOW,
            triggered=False,
            metadata={"requests_in_window": len(timestamps)},
        )

    def reset(self, user_id: str | None = None) -> None:
        """Reset rate limit counters (optionally for a specific user)."""
        if user_id is not None:
            self._windows.pop(user_id, None)
        else:
            self._windows.clear()

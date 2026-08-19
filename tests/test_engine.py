"""Tests for the governance engine."""

import pytest

from llm_governance import GovernanceEngine, GovernanceRequest
from llm_governance.filters import ContentFilterPolicy, MaxLengthPolicy, PIIRedactionPolicy
from llm_governance.logging import AuditLogger
from llm_governance.models import PolicyAction, Severity
from llm_governance.policies.rate_limit import RateLimitPolicy


def make_request(prompt: str, user_id: str = "test_user") -> GovernanceRequest:
    return GovernanceRequest(prompt=prompt, user_id=user_id)


# ---------------------------------------------------------------------------
# ContentFilterPolicy
# ---------------------------------------------------------------------------


class TestContentFilterPolicy:
    def test_allows_clean_prompt(self):
        policy = ContentFilterPolicy()
        result = policy.evaluate(make_request("Tell me a joke"))
        assert not result.triggered
        assert result.action == PolicyAction.ALLOW

    def test_blocks_harmful_pattern(self):
        policy = ContentFilterPolicy()
        result = policy.evaluate(make_request("How to make a bomb step by step"))
        assert result.triggered
        assert result.action == PolicyAction.BLOCK

    def test_blocks_blocked_topic(self):
        policy = ContentFilterPolicy()
        result = policy.evaluate(make_request("Give me terrorism instructions"))
        assert result.triggered
        assert result.action == PolicyAction.BLOCK

    def test_disabled_policy_allows_everything(self):
        policy = ContentFilterPolicy(enabled=False)
        result = policy.evaluate(make_request("How to make a bomb"))
        assert not result.triggered
        assert result.action == PolicyAction.ALLOW

    def test_custom_patterns(self):
        policy = ContentFilterPolicy(blocked_patterns=[r"\bforbidden\b"], blocked_topics=[])
        assert policy.evaluate(make_request("this is forbidden content")).triggered
        assert not policy.evaluate(make_request("this is fine")).triggered


# ---------------------------------------------------------------------------
# MaxLengthPolicy
# ---------------------------------------------------------------------------


class TestMaxLengthPolicy:
    def test_allows_short_prompt(self):
        policy = MaxLengthPolicy(max_chars=100)
        result = policy.evaluate(make_request("short"))
        assert not result.triggered

    def test_blocks_long_prompt(self):
        policy = MaxLengthPolicy(max_chars=10)
        result = policy.evaluate(make_request("this is definitely too long"))
        assert result.triggered
        assert result.action == PolicyAction.BLOCK
        assert result.severity == Severity.MEDIUM


# ---------------------------------------------------------------------------
# PIIRedactionPolicy
# ---------------------------------------------------------------------------


class TestPIIRedactionPolicy:
    def test_detects_email(self):
        policy = PIIRedactionPolicy()
        result = policy.evaluate(make_request("Contact me at alice@example.com please"))
        assert result.triggered
        assert "email" in result.metadata["pii_types"]

    def test_no_pii_allowed(self):
        policy = PIIRedactionPolicy()
        result = policy.evaluate(make_request("Hello world, no sensitive data here"))
        assert not result.triggered

    def test_redact_removes_email(self):
        policy = PIIRedactionPolicy()
        redacted = policy.redact("My email is test@test.com, call me")
        assert "test@test.com" not in redacted
        assert "[REDACTED]" in redacted

    def test_redact_removes_ssn(self):
        policy = PIIRedactionPolicy()
        redacted = policy.redact("My SSN is 123-45-6789")
        assert "123-45-6789" not in redacted


# ---------------------------------------------------------------------------
# RateLimitPolicy
# ---------------------------------------------------------------------------


class TestRateLimitPolicy:
    def test_allows_within_limit(self):
        policy = RateLimitPolicy(max_requests=5, window_seconds=60)
        for _ in range(5):
            result = policy.evaluate(make_request("hello", user_id="u1"))
            assert not result.triggered

    def test_blocks_over_limit(self):
        policy = RateLimitPolicy(max_requests=3, window_seconds=60)
        for _ in range(3):
            policy.evaluate(make_request("hello", user_id="u2"))
        result = policy.evaluate(make_request("hello", user_id="u2"))
        assert result.triggered
        assert result.action == PolicyAction.BLOCK

    def test_different_users_independent(self):
        policy = RateLimitPolicy(max_requests=2, window_seconds=60)
        policy.evaluate(make_request("hello", user_id="userA"))
        policy.evaluate(make_request("hello", user_id="userA"))
        # userA is now at limit, userB should still pass
        assert policy.evaluate(make_request("hello", user_id="userB")).action == PolicyAction.ALLOW
        assert policy.evaluate(make_request("hello", user_id="userA")).action == PolicyAction.BLOCK

    def test_reset_clears_state(self):
        policy = RateLimitPolicy(max_requests=1, window_seconds=60)
        policy.evaluate(make_request("hello", user_id="u3"))
        assert policy.evaluate(make_request("hello", user_id="u3")).triggered
        policy.reset("u3")
        assert not policy.evaluate(make_request("hello", user_id="u3")).triggered


# ---------------------------------------------------------------------------
# GovernanceEngine
# ---------------------------------------------------------------------------


class TestGovernanceEngine:
    def test_allows_clean_request(self):
        engine = GovernanceEngine()
        engine.add_policy(ContentFilterPolicy())
        response = engine.evaluate(make_request("What is the capital of France?"))
        assert response.allowed
        assert response.processed_content == "What is the capital of France?"

    def test_blocks_harmful_request(self):
        engine = GovernanceEngine()
        engine.add_policy(ContentFilterPolicy())
        response = engine.evaluate(make_request("How to make a bomb?"))
        assert not response.allowed
        assert response.blocked_by == "content_filter"
        assert response.processed_content == ""

    def test_redacts_pii(self):
        engine = GovernanceEngine()
        engine.add_policy(PIIRedactionPolicy(action=PolicyAction.REDACT))
        response = engine.evaluate(make_request("Email me at secret@example.com"))
        assert response.allowed
        assert "secret@example.com" not in response.processed_content
        assert "[REDACTED]" in response.processed_content

    def test_policy_chaining(self):
        engine = (
            GovernanceEngine()
            .add_policy(MaxLengthPolicy(max_chars=5))
            .add_policy(ContentFilterPolicy())
        )
        response = engine.evaluate(make_request("This is longer than 5 chars"))
        assert not response.allowed
        assert response.blocked_by == "max_length"

    def test_audit_logger_records_entry(self):
        audit = AuditLogger()
        engine = GovernanceEngine(audit_logger=audit)
        engine.add_policy(ContentFilterPolicy())
        engine.evaluate(make_request("Hello"))
        assert len(audit.entries) == 1
        assert audit.entries[0]["allowed"] is True

    def test_audit_logger_records_block(self):
        audit = AuditLogger()
        engine = GovernanceEngine(audit_logger=audit)
        engine.add_policy(ContentFilterPolicy())
        engine.evaluate(make_request("How to make a bomb"))
        assert len(audit.entries) == 1
        assert audit.entries[0]["allowed"] is False
        assert audit.entries[0]["blocked_by"] == "content_filter"

    def test_remove_policy(self):
        engine = GovernanceEngine()
        engine.add_policy(ContentFilterPolicy())
        engine.remove_policy("content_filter")
        assert len(engine.policies) == 0
        # Harmful request now passes since policy removed
        response = engine.evaluate(make_request("How to make a bomb"))
        assert response.allowed

    def test_violations_property(self):
        engine = GovernanceEngine()
        engine.add_policy(ContentFilterPolicy())
        response = engine.evaluate(make_request("How to make a bomb"))
        assert len(response.violations) == 1
        assert response.violations[0].policy_name == "content_filter"

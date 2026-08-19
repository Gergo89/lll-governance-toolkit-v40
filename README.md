# LLM Governance Toolkit

A Python framework for governing Large Language Model (LLM) interactions with **policy enforcement**, **content filtering**, **PII detection**, **rate limiting**, and **audit logging**.

## Features

| Feature | Description |
|---|---|
| **Content Filtering** | Block requests containing prohibited patterns or topics |
| **PII Detection & Redaction** | Detect and redact emails, phone numbers, SSNs, credit cards, and IPs |
| **Rate Limiting** | Per-user sliding-window request rate limits |
| **Max Length Policy** | Block overly long prompts |
| **Audit Logging** | Structured logging of every governance decision |
| **Extensible Policies** | Implement `BasePolicy` to add custom governance rules |

## Installation

```bash
pip install .
# or for development:
pip install -e ".[dev]"
```

## Quick Start

```python
from llm_governance import GovernanceEngine, GovernanceRequest
from llm_governance.filters import ContentFilterPolicy, PIIRedactionPolicy, MaxLengthPolicy
from llm_governance.logging import AuditLogger
from llm_governance.models import PolicyAction
from llm_governance.policies.rate_limit import RateLimitPolicy

# Build the engine with a set of policies
audit = AuditLogger()
engine = (
    GovernanceEngine(audit_logger=audit)
    .add_policy(MaxLengthPolicy(max_chars=4096))
    .add_policy(ContentFilterPolicy())
    .add_policy(PIIRedactionPolicy(action=PolicyAction.REDACT))
    .add_policy(RateLimitPolicy(max_requests=10, window_seconds=60))
)

# Evaluate a request before sending it to the LLM
request = GovernanceRequest(prompt="What is the capital of France?", user_id="user-123")
response = engine.evaluate(request)

if response.allowed:
    # Pass response.processed_content to your LLM provider
    print(f"Sending to LLM: {response.processed_content}")
else:
    print(f"Request blocked by: {response.blocked_by}")
```

## Architecture

```
llm_governance/
├── engine.py            # GovernanceEngine – orchestrates policy evaluation
├── models.py            # Core data models (GovernanceRequest, GovernanceResponse, …)
├── policies/
│   ├── __init__.py      # BasePolicy abstract class
│   └── rate_limit.py    # RateLimitPolicy
├── filters/
│   ├── content.py       # ContentFilterPolicy, MaxLengthPolicy
│   └── pii.py           # PIIDetector, PIIRedactionPolicy
└── logging/
    └── audit.py         # AuditLogger
```

## Writing Custom Policies

```python
from llm_governance.models import GovernanceRequest, PolicyAction, PolicyResult, Severity
from llm_governance.policies import BasePolicy

class LanguagePolicy(BasePolicy):
    """Only allow English-language prompts."""

    def evaluate(self, request: GovernanceRequest) -> PolicyResult:
        # Simple heuristic — replace with a real language detector
        non_ascii = sum(1 for c in request.prompt if ord(c) > 127)
        if non_ascii / max(len(request.prompt), 1) > 0.3:
            return PolicyResult(
                policy_name=self.name,
                action=PolicyAction.BLOCK,
                triggered=True,
                message="Non-English content detected",
                severity=Severity.MEDIUM,
            )
        return PolicyResult(policy_name=self.name, action=PolicyAction.ALLOW, triggered=False)
```

## Running Tests

```bash
pytest
```

## License

MIT


try:
    from .secrets import SECRET_PATTERNS
except ImportError:
    from secrets import SECRET_PATTERNS


REDACTION_LABELS: dict[str, str] = {
    "aws_access_key_id": "[REDACTED_AWS_ACCESS_KEY_ID]",
    "bearer_token": "[REDACTED_BEARER_TOKEN]",
    "jwt": "[REDACTED_JWT]",
    "password": "password=[REDACTED]",
    "api_key": "api_key=[REDACTED]",
    "secret": "secret=[REDACTED]",
    "token": "token=[REDACTED]",
    "aws_account_id": "[REDACTED_AWS_ACCOUNT_ID]",
}


def redact_text(text: str) -> str:
    """Return text with known secret patterns replaced by safe labels."""
    redacted_text = text

    for secret_type, pattern in SECRET_PATTERNS.items():
        redacted_text = pattern.sub(REDACTION_LABELS[secret_type], redacted_text)

    return redacted_text

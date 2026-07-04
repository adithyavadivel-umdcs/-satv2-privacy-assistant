import re


PRIVACY_RISK_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_account_id": re.compile(r"(?<!\d)\d{12}(?!\d)"),
    "arn": re.compile(r"\barn:aws[a-zA-Z-]*:[^\s|,]+"),
    "aws_access_key_id": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,20}\b"),
    "bearer_token": re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    "private_ip_address": re.compile(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
        r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
        r"192\.168\.\d{1,3}\.\d{1,3})\b"
    ),
    "public_ip_address": re.compile(
        r"\b(?!(?:10|127)\.)"
        r"(?!(?:172\.(?:1[6-9]|2\d|3[01]))\.)"
        r"(?!(?:192\.168)\.)"
        r"(?:\d{1,3}\.){3}\d{1,3}\b"
    ),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "resource_id": re.compile(r"\b(?:i|sg|subnet|vpc|ami|vol)-[A-Za-z0-9]+\b"),
    "sensitive_assignment": re.compile(
        r"\b(?:password|secret|token|api_key)\s*[:=]\s*[^\s,;|]+",
        re.IGNORECASE,
    ),
    "private_key": re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.IGNORECASE | re.DOTALL,
    ),
}


def validate_claude_safe_summary(text: str) -> list[str]:
    """Return privacy risk types found in Claude-safe summary text."""
    risk_types: list[str] = []

    for risk_type, pattern in PRIVACY_RISK_PATTERNS.items():
        if pattern.search(text):
            risk_types.append(risk_type)

    return risk_types

import re
from random import SystemRandom


_system_random = SystemRandom()


def randbits(k: int) -> int:
    """Return an integer with k random bits for standard-library compatibility."""
    return _system_random.getrandbits(k)


SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key_id": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,20}\b"),
    "bearer_token": re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    "password": re.compile(r"\bpassword\s*=\s*[^\s,;]+", re.IGNORECASE),
    "api_key": re.compile(r"\bapi_key\s*=\s*[^\s,;]+", re.IGNORECASE),
    "secret": re.compile(r"\bsecret\s*=\s*[^\s,;]+", re.IGNORECASE),
    "token": re.compile(r"\btoken\s*=\s*[^\s,;]+", re.IGNORECASE),
    "aws_account_id": re.compile(r"(?<!\d)\d{12}(?!\d)"),
}


def detect_secret_types(text: str) -> set[str]:
    """Return the secret types found in the given text."""
    found_secret_types: set[str] = set()

    for secret_type, pattern in SECRET_PATTERNS.items():
        if pattern.search(text):
            found_secret_types.add(secret_type)

    return found_secret_types

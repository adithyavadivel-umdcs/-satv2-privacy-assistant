SEVERITY_SCORES: dict[str, int] = {
    "critical": 100,
    "high": 80,
    "medium": 60,
    "low": 40,
    "informational": 20,
    "info": 20,
}

FINDING_NAME_KEYWORDS = [
    "public",
    "internet",
    "exposed",
    "deprecated",
    "unsupported",
    "end of support",
    "eol",
]


def prioritize_finding(
    severity: str,
    status: str,
    category: str,
    finding_name: str = "",
) -> int:
    """Return a priority score for a SATv2 finding.

    Scoring rules:
    - Critical severity starts at 100.
    - High severity starts at 80.
    - Medium severity starts at 60.
    - Low severity starts at 40.
    - Informational or Info severity starts at 20.
    - Unknown severity starts at 30.
    - FAILED status adds 10.
    - Security Exposure category adds 15.
    - Deprecated Platform category adds 15.
    - IAM Permissions category adds 10.
    - Finding names mentioning public, internet, exposed, deprecated,
      unsupported, end of support, or EOL add 10.
    - The final score is capped at 100.
    """
    score = SEVERITY_SCORES.get(severity.strip().lower(), 30)
    clean_status = status.strip().upper()
    clean_category = category.strip()
    clean_finding_name = finding_name.strip().lower()

    if clean_status == "FAILED":
        score += 10

    if clean_category == "Security Exposure":
        score += 15
    elif clean_category == "Deprecated Platform":
        score += 15
    elif clean_category == "IAM Permissions":
        score += 10

    if any(keyword in clean_finding_name for keyword in FINDING_NAME_KEYWORDS):
        score += 10

    return min(score, 100)

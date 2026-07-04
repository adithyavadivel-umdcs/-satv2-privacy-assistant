from src.prioritizer import prioritize_finding


def test_critical_failed_security_exposure_gets_high_priority_score():
    score = prioritize_finding(
        severity="Critical",
        status="FAILED",
        category="Security Exposure",
        finding_name="Public access enabled",
    )

    assert score == 100

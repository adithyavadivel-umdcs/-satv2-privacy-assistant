from src.privacy_check import validate_claude_safe_summary


def test_privacy_checker_flags_common_risk_types():
    text = (
        "arn:aws:ec2:us-east-1:123456789012:instance/i-fake123 "
        "10.0.0.1 203.0.113.10 user@example.test "
        "sg-fake123 subnet-fake123 vpc-fake123 ami-fake123 vol-fake123"
    )

    risk_types = set(validate_claude_safe_summary(text))

    assert "arn" in risk_types
    assert "aws_account_id" in risk_types
    assert "private_ip_address" in risk_types
    assert "public_ip_address" in risk_types
    assert "email" in risk_types
    assert "resource_id" in risk_types


def test_privacy_checker_allows_descriptive_security_words():
    text = "Check if secrets exist in ECS task definitions and rotate tokens safely."

    risk_types = validate_claude_safe_summary(text)

    assert "sensitive_assignment" not in risk_types


def test_privacy_checker_flags_sensitive_assignments_and_private_keys():
    text = (
        "password=fake-value token=fake-token api_key=fake-key "
        "-----BEGIN PRIVATE KEY----- fake -----END PRIVATE KEY-----"
    )

    risk_types = set(validate_claude_safe_summary(text))

    assert "sensitive_assignment" in risk_types
    assert "private_key" in risk_types

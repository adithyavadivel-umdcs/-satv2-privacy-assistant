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

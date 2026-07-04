from src.redactor import redact_text


def test_aws_access_key_is_redacted():
    text = "found key AKIAFAKE1234567890 in sample data"

    redacted_text = redact_text(text)

    assert "AKIAFAKE1234567890" not in redacted_text
    assert "[REDACTED_AWS_ACCESS_KEY_ID]" in redacted_text


def test_bearer_token_is_redacted():
    text = "request used Bearer fake-token-123456"

    redacted_text = redact_text(text)

    assert "fake-token-123456" not in redacted_text
    assert "[REDACTED_BEARER_TOKEN]" in redacted_text

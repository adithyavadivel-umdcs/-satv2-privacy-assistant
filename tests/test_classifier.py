from src.classifier import classify_finding


def test_access_denied_is_iam_permissions():
    category = classify_finding("IAM", "AccessDenied")

    assert category == "IAM Permissions"


def test_throttling_exception_is_api_throttling():
    category = classify_finding("Lambda", "ThrottlingException")

    assert category == "API Throttling"

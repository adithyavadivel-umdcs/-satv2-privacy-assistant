def classify_finding(service: str, finding_code: str, message: str = "") -> str:
    """Return a simple category for an AWS SATv2 finding."""
    text = f"{service} {finding_code} {message}".lower()

    if any(word in text for word in ["accessdenied", "unauthorizedoperation", "permission", "policy", "iam"]):
        return "IAM Permissions"

    if any(word in text for word in ["throttling", "rate exceeded", "too many requests", "limit exceeded"]):
        return "API Throttling"

    if any(word in text for word in ["notfound", "not found", "nosuch", "does not exist", "missing"]):
        return "Resource Missing"

    if any(word in text for word in ["config", "configuration", "setting", "misconfigured"]):
        return "Configuration"

    if any(word in text for word in ["public", "exposure", "exposed", "open access", "0.0.0.0/0"]):
        return "Security Exposure"

    if any(word in text for word in ["deprecated", "end of support", "unsupported runtime", "legacy"]):
        return "Deprecated Platform"

    if any(word in text for word in ["vpc", "subnet", "security group", "network", "dns", "route"]):
        return "Networking"

    if any(word in text for word in ["auth", "login", "credential", "token", "signature"]):
        return "Authentication"

    if any(word in text for word in ["validation", "invalid", "malformed", "bad request"]):
        return "Validation"

    return "Unknown"

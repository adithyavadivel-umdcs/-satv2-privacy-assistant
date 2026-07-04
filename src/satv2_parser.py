from dataclasses import dataclass

try:
    from .classifier import classify_finding
except ImportError:
    from classifier import classify_finding


@dataclass
class Finding:
    """Normalized internal representation of a SATv2 finding."""

    source: str
    service: str
    finding_name: str
    severity: str
    status: str
    region: str
    resource: str
    recommendation: str
    category: str


def _get_text(row: dict, column_name: str) -> str:
    """Return a clean string value from a row column."""
    value = row.get(column_name, "")

    if value is None:
        return ""

    return str(value).strip()


def _service_from_arn(resource_arn: str) -> str:
    """Return the AWS service name from an ARN when it is available."""
    arn_parts = resource_arn.split(":")

    if len(arn_parts) >= 3 and arn_parts[0] == "arn":
        return arn_parts[2]

    return ""


def normalize_satv2_row(row: dict) -> Finding:
    """Normalize one SATv2 CSV row into a Finding."""
    if "check_title" in row:
        finding_name = _get_text(row, "check_title")
        status = _get_text(row, "status")
        severity = _get_text(row, "severity")
        resource = ""
        region = _get_text(row, "region")
        recommendation = _get_text(row, "remediation_recommendation_text")
        service = _get_text(row, "service_name")
    else:
        finding_name = _get_text(row, "Check Name")
        status = _get_text(row, "Status")
        severity = _get_text(row, "Severity")
        resource = _get_text(row, "Resource ARN")
        region = _get_text(row, "Region")
        recommendation = _get_text(row, "Recommendation")
        service = _service_from_arn(resource)

    category = classify_finding(service, finding_name, recommendation)

    # TODO: Add mappings for any additional SATv2 export columns once the full
    # CSV header list is known.
    # TODO: Add fallback column names if SATv2 exports use different labels.
    return Finding(
        source="SATv2",
        service=service,
        finding_name=finding_name,
        severity=severity,
        status=status,
        region=region,
        resource=resource,
        recommendation=recommendation,
        category=category,
    )

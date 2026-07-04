from src.satv2_parser import normalize_satv2_row


def test_title_case_satv2_headers_are_normalized():
    row = {
        "Check Name": "Security group allows public SSH",
        "Status": "FAILED",
        "Severity": "High",
        "Resource ARN": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-fake123",
        "Region": "us-east-1",
        "Recommendation": "Restrict inbound SSH access",
    }

    finding = normalize_satv2_row(row)

    assert finding.finding_name == "Security group allows public SSH"
    assert finding.status == "FAILED"
    assert finding.severity == "High"
    assert finding.service == "ec2"
    assert finding.region == "us-east-1"
    assert finding.category == "Security Exposure"


def test_lowercase_prowler_sat_headers_are_normalized():
    row = {
        "check_title": "Launch template uses deprecated AMI",
        "status": "FAILED",
        "service_name": "autoscaling",
        "severity": "High",
        "region": "us-west-2",
        "remediation_recommendation_text": "Update launch template AMI",
    }

    finding = normalize_satv2_row(row)

    assert finding.finding_name == "Launch template uses deprecated AMI"
    assert finding.status == "FAILED"
    assert finding.severity == "High"
    assert finding.service == "autoscaling"
    assert finding.region == "us-west-2"
    assert finding.recommendation == "Update launch template AMI"
    assert finding.category == "Deprecated Platform"

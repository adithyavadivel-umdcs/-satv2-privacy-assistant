import argparse
import re
from html import escape
from pathlib import Path

import pandas as pd

from classifier import classify_finding
from prioritizer import prioritize_finding
from privacy_check import PRIVACY_RISK_PATTERNS, validate_claude_safe_summary
from redactor import redact_text
from satv2_parser import normalize_satv2_row


OUTPUT_PATH = Path("output/sanitized_errors.csv")
SUMMARY_PATH = Path("output/summary.md")
HTML_REPORT_PATH = Path("output/report.html")
CLAUDE_SAFE_SUMMARY_PATH = Path("output/claude_safe_summary.md")
MAX_DISPLAY_GROUPS = 50
TRUNCATION_NOTE = "Only the top 50 findings are shown."
HOSTNAME_PATTERN = re.compile(r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")


def sanitize_claude_value(value) -> str:
    """Return a Markdown-safe value for the Claude-safe summary."""
    safe_value = redact_text(str(value)).replace("|", "/").replace("\n", " ").strip()

    for pattern in PRIVACY_RISK_PATTERNS.values():
        safe_value = pattern.sub("[REDACTED]", safe_value)

    safe_value = HOSTNAME_PATTERN.sub("[REDACTED_HOSTNAME]", safe_value)

    return safe_value or "N/A"


def format_breakdown(values: pd.Series) -> str:
    """Return a compact count breakdown for the executive overview."""
    if values.empty:
        return "None"

    parts = []

    for name, count in values.head(5).items():
        parts.append(f"{sanitize_claude_value(name)} ({count})")

    return ", ".join(parts)


def has_satv2_columns(rows: pd.DataFrame) -> bool:
    """Return True when the CSV looks like a SATv2 export."""
    title_case_columns = {
        "Check Name",
        "Status",
        "Severity",
        "Resource ARN",
        "Region",
        "Recommendation",
    }
    lowercase_columns = {
        "check_title",
        "status",
        "service_name",
        "severity",
        "region",
        "remediation_recommendation_text",
    }

    return title_case_columns.issubset(rows.columns) or lowercase_columns.issubset(
        rows.columns
    )


def normalize_report_rows(sanitized_rows: pd.DataFrame) -> pd.DataFrame:
    """Return rows with common report columns for grouping."""
    if has_satv2_columns(sanitized_rows):
        findings = [
            normalize_satv2_row(row)
            for row in sanitized_rows.to_dict(orient="records")
        ]
        return pd.DataFrame(
            [
                {
                    "category": finding.category,
                    "service": finding.service,
                    "finding": finding.finding_name,
                    "region": finding.region,
                    "severity": finding.severity,
                    "status": finding.status,
                    "recommendation": finding.recommendation,
                }
                for finding in findings
            ]
        )

    report_rows = pd.DataFrame()
    report_rows["service"] = sanitized_rows.get("service", "")
    report_rows["finding"] = sanitized_rows.get("error_code", "")
    report_rows["region"] = sanitized_rows.get("region", "")
    report_rows["severity"] = sanitized_rows.get("severity", "")
    report_rows["status"] = sanitized_rows.get("status", "")
    report_rows["recommendation"] = ""
    report_rows["category"] = sanitized_rows.apply(
        lambda row: classify_finding(
            str(row.get("service", "")),
            str(row.get("error_code", "")),
            str(row.get("message", "")),
        ),
        axis=1,
    )
    return report_rows


def get_grouped_findings() -> pd.DataFrame:
    """Return sanitized findings grouped by SATv2 report fields."""
    sanitized_rows = pd.read_csv(OUTPUT_PATH)
    report_rows = normalize_report_rows(sanitized_rows)
    report_rows["priority_score"] = report_rows.apply(
        lambda row: prioritize_finding(
            str(row["severity"]),
            str(row["status"]),
            str(row["category"]),
            str(row["finding"]),
        ),
        axis=1,
    )
    return (
        report_rows.groupby(
            [
                "finding",
                "service",
                "severity",
                "status",
                "region",
                "category",
                "priority_score",
                "recommendation",
            ]
        )
        .size()
        .reset_index(name="count")
        .sort_values(by=["priority_score", "count"], ascending=False)
    )


def get_display_findings(grouped_findings: pd.DataFrame) -> tuple[pd.DataFrame, bool]:
    """Return all groups unless there are more than the display limit."""
    is_truncated = len(grouped_findings) > MAX_DISPLAY_GROUPS

    if is_truncated:
        return grouped_findings.head(MAX_DISPLAY_GROUPS), True

    return grouped_findings, False


def write_summary(total_rows: int, grouped_findings: pd.DataFrame) -> None:
    """Write a Markdown findings summary grouped by service, error code, and region."""
    display_findings, is_truncated = get_display_findings(grouped_findings)

    with SUMMARY_PATH.open("w", encoding="utf-8") as summary_file:
        summary_file.write("# AWS SATv2 Findings Summary\n\n")
        summary_file.write(f"Total rows processed: {total_rows}\n\n")
        summary_file.write("## Top Finding Groups\n\n")
        summary_file.write(
            "| finding_name | severity | status | region | category | Priority Score | finding_count |\n"
        )
        summary_file.write("| --- | --- | --- | --- | --- | --- | --- |\n")

        for row in display_findings.itertuples(index=False):
            summary_file.write(
                f"| {row.finding} | {row.severity} | {row.status} | {row.region} | {row.category} | {row.priority_score} | {row.count} |\n"
            )

        if is_truncated:
            summary_file.write(f"\n{TRUNCATION_NOTE}\n")


def write_html_report(total_rows: int, grouped_findings: pd.DataFrame) -> None:
    """Write a simple HTML report with grouped sanitized finding counts."""
    display_findings, is_truncated = get_display_findings(grouped_findings)

    with HTML_REPORT_PATH.open("w", encoding="utf-8") as report_file:
        report_file.write(
            """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>AWS SATv2 Findings Analyzer Report</title>
  <style>
    body {
      font-family: Arial, sans-serif;
      margin: 40px;
      color: #1f2937;
      background: #f9fafb;
    }
    main {
      max-width: 900px;
      margin: 0 auto;
      background: #ffffff;
      padding: 24px;
      border: 1px solid #e5e7eb;
      border-radius: 8px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 16px;
    }
    th,
    td {
      padding: 10px;
      border-bottom: 1px solid #e5e7eb;
      text-align: left;
    }
    th {
      background: #f3f4f6;
    }
  </style>
</head>
<body>
  <main>
    <h1>AWS SATv2 Findings Analyzer Report</h1>
"""
        )
        report_file.write(f"    <p>Total rows processed: {total_rows}</p>\n")
        report_file.write("    <h2>Top Finding Groups</h2>\n")
        report_file.write("    <table>\n")
        report_file.write("      <thead>\n")
        report_file.write("        <tr>\n")
        report_file.write("          <th>finding_name</th>\n")
        report_file.write("          <th>severity</th>\n")
        report_file.write("          <th>status</th>\n")
        report_file.write("          <th>region</th>\n")
        report_file.write("          <th>category</th>\n")
        report_file.write("          <th>Priority Score</th>\n")
        report_file.write("          <th>finding_count</th>\n")
        report_file.write("        </tr>\n")
        report_file.write("      </thead>\n")
        report_file.write("      <tbody>\n")

        for row in display_findings.itertuples(index=False):
            report_file.write("        <tr>\n")
            report_file.write(f"          <td>{escape(str(row.finding))}</td>\n")
            report_file.write(f"          <td>{escape(str(row.severity))}</td>\n")
            report_file.write(f"          <td>{escape(str(row.status))}</td>\n")
            report_file.write(f"          <td>{escape(str(row.region))}</td>\n")
            report_file.write(f"          <td>{escape(str(row.category))}</td>\n")
            report_file.write(f"          <td>{row.priority_score}</td>\n")
            report_file.write(f"          <td>{row.count}</td>\n")
            report_file.write("        </tr>\n")

        report_file.write(
            """      </tbody>
    </table>
"""
        )

        if is_truncated:
            report_file.write(f"    <p>{TRUNCATION_NOTE}</p>\n")

        report_file.write(
            """  </main>
</body>
</html>
"""
        )


def write_claude_safe_summary(total_rows: int, grouped_findings: pd.DataFrame) -> None:
    """Write a grouped summary that is safe to paste into Claude."""
    display_findings, is_truncated = get_display_findings(grouped_findings)
    severity_breakdown = (
        grouped_findings.groupby("severity")["count"].sum().sort_values(ascending=False)
    )
    top_services = (
        grouped_findings.groupby("service")["count"].sum().sort_values(ascending=False)
    )
    top_regions = (
        grouped_findings.groupby("region")["count"].sum().sort_values(ascending=False)
    )
    summary_lines = [
        "# Claude-Safe SATv2 Summary",
        "",
        "## Executive Overview",
        f"- Total findings: {total_rows}",
        f"- Unique finding groups: {len(grouped_findings)}",
        f"- Severity breakdown: {format_breakdown(severity_breakdown)}",
        f"- Top affected services: {format_breakdown(top_services)}",
        f"- Top affected regions: {format_breakdown(top_regions)}",
        "",
        "## Top Priority Findings",
        "",
        "| finding_name | service | severity | status | region | category | priority_score | count | sanitized_recommendation |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for row in display_findings.itertuples(index=False):
        summary_lines.append(
            f"| {sanitize_claude_value(row.finding)} | {sanitize_claude_value(row.service)} | {sanitize_claude_value(row.severity)} | {sanitize_claude_value(row.status)} | {sanitize_claude_value(row.region)} | {sanitize_claude_value(row.category)} | {row.priority_score} | {row.count} | {sanitize_claude_value(row.recommendation)} |"
        )

    if is_truncated:
        summary_lines.extend(["", TRUNCATION_NOTE])

    summary_lines.extend(
        [
            "",
            "## Research Questions for Claude",
            "- What is the likely root cause of the highest-priority findings?",
            "- What AWS best-practice remediation should be applied?",
            "- What implementation order should be followed?",
            "- Which items are quick wins?",
            "- What are the risks of not fixing these findings?",
            "- Which findings are likely related and should be remediated together?",
            "",
            "## Privacy Note",
            "This summary was generated from locally sanitized data. Raw CSV rows, ARNs, account IDs, resource IDs, IPs, emails, hostnames, internal names, and sensitive credential values are excluded.",
            "",
        ]
    )
    summary_text = "\n".join(summary_lines)
    risk_types = validate_claude_safe_summary(summary_text)

    if risk_types:
        print("Warning: Claude-safe summary may contain privacy risks.")
        print(f"Risk types found: {', '.join(sorted(risk_types))}")

    CLAUDE_SAFE_SUMMARY_PATH.write_text(summary_text, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="Create sanitized AWS SATv2 finding reports from a CSV file."
    )
    parser.add_argument("csv_file", help="Path to the CSV file")

    args = parser.parse_args()
    csv_path = Path(args.csv_file)

    if not csv_path.exists():
        print(f"File not found: {csv_path}")
        return

    OUTPUT_PATH.parent.mkdir(exist_ok=True)
    total_rows = 0
    write_header = True

    for chunk in pd.read_csv(csv_path, chunksize=1000):
        total_rows += len(chunk)
        sanitized_chunk = chunk.map(lambda value: redact_text(str(value)))
        sanitized_chunk.to_csv(
            OUTPUT_PATH,
            mode="w" if write_header else "a",
            header=write_header,
            index=False,
        )
        write_header = False

    grouped_findings = get_grouped_findings()
    write_summary(total_rows, grouped_findings)
    write_html_report(total_rows, grouped_findings)
    write_claude_safe_summary(total_rows, grouped_findings)

    print(f"Total rows: {total_rows}")
    print(f"Sanitized CSV written to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()

import argparse
from html import escape
from pathlib import Path

import pandas as pd

from classifier import classify_finding
from prioritizer import prioritize_finding
from privacy_check import validate_claude_safe_summary
from redactor import redact_text
from satv2_parser import normalize_satv2_row


OUTPUT_PATH = Path("output/sanitized_errors.csv")
SUMMARY_PATH = Path("output/summary.md")
HTML_REPORT_PATH = Path("output/report.html")
CLAUDE_SAFE_SUMMARY_PATH = Path("output/claude_safe_summary.md")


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
                "severity",
                "status",
                "region",
                "category",
                "priority_score",
            ]
        )
        .size()
        .reset_index(name="count")
        .sort_values(by=["priority_score", "count"], ascending=False)
    )


def write_summary(total_rows: int, grouped_findings: pd.DataFrame) -> None:
    """Write a Markdown findings summary grouped by service, error code, and region."""
    with SUMMARY_PATH.open("w", encoding="utf-8") as summary_file:
        summary_file.write("# AWS SATv2 Findings Summary\n\n")
        summary_file.write(f"Total rows processed: {total_rows}\n\n")
        summary_file.write("## Top Finding Groups\n\n")
        summary_file.write(
            "| finding_name | severity | status | region | category | Priority Score | finding_count |\n"
        )
        summary_file.write("| --- | --- | --- | --- | --- | --- | --- |\n")

        for row in grouped_findings.itertuples(index=False):
            summary_file.write(
                f"| {row.finding} | {row.severity} | {row.status} | {row.region} | {row.category} | {row.priority_score} | {row.count} |\n"
            )


def write_html_report(total_rows: int, grouped_findings: pd.DataFrame) -> None:
    """Write a simple HTML report with grouped sanitized finding counts."""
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

        for row in grouped_findings.itertuples(index=False):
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
  </main>
</body>
</html>
"""
        )


def write_claude_safe_summary(total_rows: int, grouped_findings: pd.DataFrame) -> None:
    """Write a grouped summary that is safe to paste into Claude."""
    summary_lines = [
        "# Claude-Safe SATv2 Summary",
        "",
        f"Total findings: {total_rows}",
        "",
        "## Top Findings",
        "",
        "| finding_name | severity | status | region | category | priority_score | count |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]

    for row in grouped_findings.itertuples(index=False):
        summary_lines.append(
            f"| {row.finding} | {row.severity} | {row.status} | {row.region} | {row.category} | {row.priority_score} | {row.count} |"
        )

    summary_lines.extend(
        [
            "",
            "This summary was generated from locally redacted data. Raw CSV contents were not included.",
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

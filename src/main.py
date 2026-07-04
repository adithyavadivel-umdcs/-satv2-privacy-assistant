import argparse
from html import escape
from pathlib import Path

import pandas as pd

from redactor import redact_text


OUTPUT_PATH = Path("output/sanitized_errors.csv")
SUMMARY_PATH = Path("output/summary.md")
HTML_REPORT_PATH = Path("output/report.html")


def get_grouped_findings() -> pd.DataFrame:
    """Return sanitized findings grouped by service, error code, and region."""
    sanitized_rows = pd.read_csv(OUTPUT_PATH)
    return (
        sanitized_rows.groupby(["service", "error_code", "region"])
        .size()
        .reset_index(name="count")
        .sort_values(by="count", ascending=False)
    )


def write_summary(total_rows: int, grouped_findings: pd.DataFrame) -> None:
    """Write a Markdown findings summary grouped by service, error code, and region."""
    with SUMMARY_PATH.open("w", encoding="utf-8") as summary_file:
        summary_file.write("# AWS SATv2 Findings Summary\n\n")
        summary_file.write(f"Total rows processed: {total_rows}\n\n")
        summary_file.write("## Top Finding Groups\n\n")
        summary_file.write("| service | error_code | region | finding_count |\n")
        summary_file.write("| --- | --- | --- | --- |\n")

        for row in grouped_findings.itertuples(index=False):
            summary_file.write(
                f"| {row.service} | {row.error_code} | {row.region} | {row.count} |\n"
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
        report_file.write("          <th>service</th>\n")
        report_file.write("          <th>error_code</th>\n")
        report_file.write("          <th>region</th>\n")
        report_file.write("          <th>finding_count</th>\n")
        report_file.write("        </tr>\n")
        report_file.write("      </thead>\n")
        report_file.write("      <tbody>\n")

        for row in grouped_findings.itertuples(index=False):
            report_file.write("        <tr>\n")
            report_file.write(f"          <td>{escape(str(row.service))}</td>\n")
            report_file.write(f"          <td>{escape(str(row.error_code))}</td>\n")
            report_file.write(f"          <td>{escape(str(row.region))}</td>\n")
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

    print(f"Total rows: {total_rows}")
    print(f"Sanitized CSV written to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()

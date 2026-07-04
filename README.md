# AWS SATv2 Findings Assistant

AWS SATv2 Findings Assistant is a local-first Python CLI tool for processing AWS SATv2 CSV exports. It redacts sensitive information, classifies and prioritizes findings, and generates safe summaries that can be used for AI-assisted remediation planning.

## Project Overview

AWS SATv2 exports can be large and difficult to review manually. They may also contain sensitive AWS information such as account IDs, ARNs, resource identifiers, tokens, or other operational details.

AI assistants can help summarize findings, identify remediation themes, and suggest next steps, but raw CSV exports should not be pasted directly into an AI assistant. This project solves that problem by sanitizing and summarizing findings locally first.

The tool reads a CSV file on your machine, redacts sensitive values, groups related findings, assigns priority scores, and generates reports. Claude-safe summaries include only grouped, sanitized finding data.

## Features

- Streaming CSV processing with chunked reads
- Secret detection
- Secret redaction
- SATv2 CSV parsing
- Finding classification
- Priority scoring
- HTML report generation
- Markdown report generation
- Claude-safe summary generation
- Privacy validation before Claude-safe summaries are written

## Project Structure

```text
.
├── data/
│   ├── sample_errors.csv
│   └── sample_satv2_findings.csv
├── output/
│   ├── claude_prompt.md
│   ├── claude_safe_summary.md
│   ├── report.html
│   ├── sanitized_errors.csv
│   └── summary.md
├── src/
│   ├── classifier.py
│   ├── main.py
│   ├── privacy_check.py
│   ├── prioritizer.py
│   ├── redactor.py
│   ├── satv2_parser.py
│   └── secrets.py
├── tests/
│   ├── test_classifier.py
│   ├── test_prioritizer.py
│   ├── test_privacy_check.py
│   └── test_redactor.py
├── README.md
└── requirements.txt
```

Note: `output/` contains generated files and is ignored by Git.

## Installation

Create and activate a Python virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the CLI with a SATv2 CSV export:

```bash
python src/main.py data/sample_satv2_findings.csv
```

The tool validates that the input file exists, processes the CSV locally, writes a redacted CSV, and generates reports.

Generated files:

- `output/sanitized_errors.csv`: locally redacted CSV output
- `output/summary.md`: Markdown summary of grouped findings
- `output/report.html`: simple HTML report for local review
- `output/claude_safe_summary.md`: sanitized grouped summary intended for Claude
- `output/claude_prompt.md`: reusable prompt to paste into Claude with the safe summary

## Security

- Raw CSVs never leave the local machine.
- Sensitive values are redacted before summaries are generated.
- Claude receives only sanitized summaries.
- The Claude-safe summary excludes raw CSV contents, Resource ARNs, account IDs, raw messages, and secrets.
- A privacy validation step checks Claude-safe summaries for risky patterns before writing them.

## Future Improvements

- Configurable column mappings
- Additional AWS assessment formats
- Better recommendation engine
- Optional local LLM support

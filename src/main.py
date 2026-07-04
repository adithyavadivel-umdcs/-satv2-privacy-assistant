import argparse
from pathlib import Path

import pandas as pd

from redactor import redact_text


OUTPUT_PATH = Path("output/sanitized_errors.csv")


def main():
    parser = argparse.ArgumentParser(
        description="Create a sanitized copy of an AWS error CSV file."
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

    print(f"Total rows: {total_rows}")
    print(f"Sanitized CSV written to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()

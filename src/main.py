import argparse
from pathlib import Path

import pandas as pd


def main():
    parser = argparse.ArgumentParser(
        description="Count rows in an AWS error CSV file."
    )
    parser.add_argument("csv_file", help="Path to the CSV file")

    args = parser.parse_args()
    csv_path = Path(args.csv_file)

    if not csv_path.exists():
        print(f"File not found: {csv_path}")
        return

    total_rows = 0

    for chunk in pd.read_csv(csv_path, chunksize=1000):
        total_rows += len(chunk)

    print(f"Total rows: {total_rows}")


if __name__ == "__main__":
    main()

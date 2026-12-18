
#!/usr/bin/env python3

"""
Synthetic Data Generator - Member 4

Generates clearly labeled synthetic records for isolated
academic lab testing. Does not collect real user data.
"""

import argparse
import csv
import json
import os
from datetime import datetime, timezone
from faker import Faker

fake = Faker()

# Number of records generated for each preset
SIZE_PRESETS = {
    "small": 20,
    "medium": 100,
    "large": 500,
}


def generate_record():
    """Generate one clearly synthetic test record."""

    return {
        "id": fake.uuid4(),
        "fake_name": fake.name(),
        "fake_email": f"{fake.user_name()}@example.test",
        "fake_note": fake.sentence(nb_words=12),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tag": "SYNTHETIC-TEST-DATA-ONLY",
    }


def write_json(records, out_path):
    with open(out_path, "w", encoding="utf-8") as file:
        json.dump(records, file, indent=4, ensure_ascii=False)


def write_csv(records, out_path):
    with open(out_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=records[0].keys()
        )
        writer.writeheader()
        writer.writerows(records)


def write_txt(records, out_path):
    with open(out_path, "w", encoding="utf-8") as file:
        for record in records:
            for key, value in record.items():
                file.write(f"{key}: {value}\n")
            file.write("-" * 50 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Generate synthetic records for isolated lab testing."
    )

    parser.add_argument(
        "--format",
        choices=["json", "csv", "txt"],
        default="json"
    )

    parser.add_argument(
        "--size",
        choices=["small", "medium", "large"],
        default="small"
    )

    parser.add_argument(
        "--count",
        type=int,
        help="Optional custom number of records."
    )

    parser.add_argument(
        "--out",
        default="data",
        help="Output directory."
    )

    args = parser.parse_args()

    count = args.count if args.count is not None else SIZE_PRESETS[args.size]

    if count <= 0:
        parser.error("--count must be a positive integer.")

    os.makedirs(args.out, exist_ok=True)

    records = [generate_record() for _ in range(count)]

    out_path = os.path.join(
        args.out,
        f"synthetic_{args.size}.{args.format}"
    )

    if args.format == "json":
        write_json(records, out_path)

    elif args.format == "csv":
        write_csv(records, out_path)

    else:
        write_txt(records, out_path)

    print(f"[+] Format: {args.format}")
    print(f"[+] Size preset: {args.size}")
    print(f"[+] Records generated: {count}")
    print(f"[+] Output: {out_path}")
    print("[+] All records are synthetic test data.")


if __name__ == "__main__":
    main()


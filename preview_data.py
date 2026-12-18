import json

with open("data/synthetic_small.json", "r", encoding="utf-8") as f:
    records = json.load(f)

print(f"Total records: {len(records)}")
all_synthetic = all(r.get("tag") == "SYNTHETIC-TEST-DATA-ONLY" for r in records)
print(f"All tagged SYNTHETIC-TEST-DATA-ONLY: {all_synthetic}\n")

for rec in records[:2]:
    print(rec)

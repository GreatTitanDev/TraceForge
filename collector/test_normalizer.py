import json
from pathlib import Path

from normalizer import normalize_event

BASE_DIR = Path(r"C:\TraceForge")

evidence_file = BASE_DIR / "evidence" / "sysmon-export.json"

records = json.loads(evidence_file.read_text(encoding="utf-8-sig"))

if isinstance(records, dict):
    records = [records]

normalized = []

for record in records:
    try:
        normalized.append(normalize_event(record))
    except Exception as e:
        print(f"Record {record.get("RecordId")} failed: {error}")

output_file = BASE_DIR /"evidence" / "normalized-events.json"

output_file.write_text(
    json.dumps(normalized, indent=4),
    encoding="utf-8"
)

print("\n ============= Normalization =============")
print(f"Original records: {len(records)}")
print(f"Normalized records: {len(normalized)}")
print(f"Failed records: {len(records) - len(normalized)}")
print(f"Output file: {output_file}")
print("=========================================\n")

import json
import hashlib
import subprocess
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

BASE_DIR = Path(r"C:\TraceForge")

EXPORT_SCRIPT = BASE_DIR / "scripts" / "export-evidence.ps1"
EVIDENCE_FILE = BASE_DIR / "evidence" / "sysmon-export.json"
MANIFEST_FILE = BASE_DIR / "evidence" / "manifest.json"

def run_export():
    print("[*] Collecting Windows event evidence...")

    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(EXPORT_SCRIPT)
        ],
        capture_output=True,
        text=True
    )

    print(result.stdout)

    if result.stderr:
        print(result.stderr)

    if result.returncode != 0:
        raise RuntimeError("Evidence export failed.")

def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()

def inspect_evidence():
    raw_bytes = EVIDENCE_FILE.read_bytes()

    records = json.loads(
        raw_bytes.decode("utf-8-sig")
    )

    if isinstance(records, dict):
        records = [records]

    if not records:
        raise ValueError("Evidence contains no records.")

    event_counts = Counter(
        str(record["EventId"])
        for record in records
    )

    timestamps = [
        record["TimeCreatedUtc"]
        for record in records
    ]

    file_hash = calculate_sha256(EVIDENCE_FILE)

    manifest = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "source": "Microsoft-Windows-Sysmon/Operational",
        "evidence_file": EVIDENCE_FILE.name,
        "sha256": file_hash,
        "file_size_bytes": len(raw_bytes),
        "record_count": len(records),
        "event_counts": dict(event_counts),
        "first_event_timestamp": min(timestamps),
        "last_event_timestamp": max(timestamps)
    }

    MANIFEST_FILE.write_text(
        json.dumps(manifest, indent=4),
        encoding="utf-8"
    )

    print("\n========== TRACEFORGE ==========")
    print(f"Records: {len(records)}")
    print(f"SHA-256: {file_hash}")
    print(f"Event counts: {dict(event_counts)}")
    print(f"Manifest: {MANIFEST_FILE}")
    print("================================")

if __name__ == "__main__":
    run_export()
    inspect_evidence()
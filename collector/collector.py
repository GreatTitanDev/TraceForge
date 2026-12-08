import json
import hashlib
import subprocess
from pathlib import Path
from collections import Counter
from datetime import datatime, timezone

BASE_DIR = Path(r"C:/TraceForge")

EXPORT_SCRIPT = BASE_DIR / "scripts" / "export-evidence.ps1"
EVIDENCE_FILE = BASE_DIR / "evidence" / "sysmon-export.json"
MANIFEST_FILE = BASE_DIR / "evidence" / "manifest.json"

def run_exporter():
    print("[-] Collecting Windows event evidence ...")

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
        raise RuntimeError(f"Exporter script failed with exit code {result.returncode}")


def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path,"rb" ) as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha256_hash.update(chunk)

    return sha256_hash.hexdigest()

def inspect_evidence():
    raw_bytes = EVIDENCE_FILE.read_bytes()

    records = json.loads(
        raw_bytes.decode("utf-8")
    )

    if isinstance(records, dict):
        records = [records]
    if not records:
        raise ValueError("No records found in evidence file.")

    event_counts = Counter(
        str(record["EventID"])
        for record in records
    )

    timestamps = [
        record["TimeCreatedUtc"]
        for record in records
    ]

    file_hash = calculate_sha256(EVIDENCE_FILE)

    manifest = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "source": "Micorosoft-Windows-Sysmon/Operational",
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

    print("\n================ TraceForge  ================")
    print(f"Records: {len(records)}")
    print(f"SHA-256: {file_hash}")
    print(f"Event counts: {dict(event_counts)}")
    print(f"First event timestamp: {manifest['first_event_timestamp']}")
    print(f"Last event timestamp: {manifest['last_event_timestamp']}")
    print("=============================================")


if __name__ == "__main__":
    run_exporter()
    inspect_evidence()
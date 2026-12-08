
import json
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path(r"C:\TraceForge")

INPUT_FILE = BASE_DIR / "evidence" / "normalized-events.json"
OUTPUT_FILE = BASE_DIR / "evidence" / "process-tree.json"


def load_events():
    with INPUT_FILE.open("r", encoding="utf-8") as file:
        return json.load(file)


def build_process_tree(events):
    processes = {}
    children = defaultdict(list)

    process_events = [
        event for event in events
        if event["event_id"] == 1
    ]

    for event in process_events:
        guid = event.get("process_guid")

        if not guid:
            continue

        processes[guid] = {
            "process_guid": guid,
            "process_id": event.get("process_id"),
            "image": event.get("image"),
            "command_line": event.get("command_line"),
            "parent_process_guid": event.get(
                "parent_process_guid"
            ),
            "parent_image": event.get("parent_image"),
            "timestamp": event.get("timestamp"),
            "children": []
        }

    roots = []
    orphans = []

    for guid, process in processes.items():
        parent_guid = process["parent_process_guid"]

        if parent_guid in processes:
            children[parent_guid].append(guid)
        elif parent_guid:
            orphans.append(guid)
        else:
            roots.append(guid)

    for parent_guid, child_guids in children.items():
        processes[parent_guid]["children"] = child_guids

    return {
        "process_count": len(processes),
        "root_count": len(roots),
        "orphan_count": len(orphans),
        "roots": roots,
        "orphans": orphans,
        "processes": processes
    }


def main():
    events = load_events()
    result = build_process_tree(events)

    OUTPUT_FILE.write_text(
        json.dumps(result, indent=4),
        encoding="utf-8"
    )

    print("\n========== PROCESS CORRELATION ==========")
    print(f"Process creations: {result['process_count']}")
    print(f"Root processes: {result['root_count']}")
    print(f"Orphan processes: {result['orphan_count']}")
    print(f"Output: {OUTPUT_FILE}")
    print("=========================================")


if __name__ == "__main__":
    main()

import xml.etree.ElementTree as ET

def normalize_event(record):
    root = ET.fromstring(record["RawXml"])

    system = root.find("System")
    event_data = root.find("EventData")

    fields = {}

    if event_data is not None:
        for item in event_data.findall("Data"):
            name = item.get("Name")

            if name:
                fields[name] = item.text
    return {
        "event_id": int(record["EventId"]),
        "record_id": int(record["RecordId"]),
        "timestamp": record["TimeCreatedUtc"],
        "computer": record["MachineName"],
        "process_guid": fields.get("ProcessGuid"),
        "process_id": fields.get("ProcessId"),
        "image": fields.get("Image"),
        "parent_process_guid": fields.get("ParentProcessGuid"),
        "parent_process_id": fields.get("ParentProcessId"),
        "parent_image": fields.get("ParentImage"),
        "command_line": fields.get("CommandLine"),
        "destination_ip": fields.get("DestinationIp"),
        "destination_port": fields.get("DestinationPort"),
        "protocol": fields.get("Protocol"),
        "target_filename": fields.get("TargetFilename"),
        "target_object": fields.get("TargetObject"),
        "details": fields
    }
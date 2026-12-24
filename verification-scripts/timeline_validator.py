import csv
import json
import sys
from datetime import datetime

def validate_timeline(csv_path, ioc_path):
    with open(ioc_path, 'r', encoding='utf-8') as f:
        known_iocs = set(json.load(f).get("iocs", []))

    events = []
    matched_iocs = set()
    anomalies = []

    with open(csv_path, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        prev_time = None

        for idx, row in enumerate(reader, start=2):
            ts_str = row.get("timestamp_utc", "").strip()
            desc = row.get("description", "").strip()
            artifact = row.get("artifact", "").strip()

            try:
                current_time = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                anomalies.append(f"Row {idx}: Invalid UTC timestamp format '{ts_str}'")
                continue

            if prev_time and current_time < prev_time:
                anomalies.append(f"Row {idx}: Out-of-order timestamp ({ts_str} < {prev_time})")

            for ioc in known_iocs:
                if ioc in desc or ioc in artifact:
                    matched_iocs.add(ioc)

            events.append(row)
            prev_time = current_time

    report = {
        "total_events_validated": len(events),
        "chronological_integrity": len(anomalies) == 0,
        "anomalies": anomalies,
        "iocs_verified": list(matched_iocs),
        "unmatched_iocs": list(known_iocs - matched_iocs)
    }
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python timeline_validator.py <timeline.csv> <iocs.json>")
        sys.exit(1)
    validate_timeline(sys.argv[1], sys.argv[2])

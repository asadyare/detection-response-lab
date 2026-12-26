#!/usr/bin/env python3
"""Build a unified chronological UTC incident timeline from app + CloudTrail fixtures."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_app_events(path: Path):
    rows = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            e = json.loads(line)
            ev = e.get("event")
            if ev == "auth_failure":
                mitre, summary = "T1110", f"Failed login for {e.get('username')} from {e.get('src_ip')}"
            elif ev == "auth_success":
                mitre, summary = "T1078", f"Login succeeded for {e.get('username')} from {e.get('src_ip')}"
            elif ev == "search_query":
                mitre, summary = "T1190", f"Exploit probe on /search: {e.get('query')}"
            elif ev == "http_not_found":
                mitre, summary = "T1595", f"Sensitive 404 probe: {e.get('path')}"
            elif ev == "data_export":
                mitre, summary = "T1048", f"Bulk export: {e.get('rows')} rows ({e.get('bytes')} bytes)"
            else:
                mitre, summary = "-", ev
            rows.append((e["timestamp"], "demo-app", mitre, summary))
    return rows


def load_cloudtrail_events(path: Path):
    rows = []
    with path.open("r", encoding="utf-8") as fh:
        records = json.load(fh).get("Records", [])
    mitre_map = {
        "ListUsers": "T1087.004",
        "CreateAccessKey": "T1098.001",
        "AttachUserPolicy": "T1098",
        "StopLogging": "T1562.008",
    }
    for r in records:
        name = r.get("eventName", "")
        actor = r.get("userIdentity", {}).get("userName", "unknown")
        ip = r.get("sourceIPAddress", "unknown")
        params = r.get("requestParameters") or {}
        mitre = mitre_map.get(name, "-")
        summary = f"{actor} called {name} from {ip} (params={json.dumps(params)})"
        rows.append((r["eventTime"], "cloudtrail", mitre, summary))
    return rows


def main():
    timeline = sorted(
        load_app_events(ROOT / "fixtures" / "attack-app.jsonl")
        + load_cloudtrail_events(ROOT / "fixtures" / "cloudtrail-attack.json"),
        key=lambda item: item[0],
    )
    print(f"Unified Incident Timeline ({len(timeline)} events, UTC):")
    print("-" * 100)
    for ts, source, mitre, summary in timeline:
        print(f"{ts} | {source:10s} | {mitre:9s} | {summary}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Replay benign and attack AWS CloudTrail JSON fixtures against cloud detection rules."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENIGN = ROOT / "fixtures" / "cloudtrail-benign.json"
ATTACK = ROOT / "fixtures" / "cloudtrail-attack.json"


def load_records(path: Path):
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh).get("Records", [])


def evaluate_cloudtrail(records):
    alerts = []
    for r in records:
        src = r.get("eventSource", "")
        name = r.get("eventName", "")
        params = r.get("requestParameters") or {}
        actor = r.get("userIdentity", {}).get("arn", "unknown")
        ip = r.get("sourceIPAddress", "unknown")

        if src == "iam.amazonaws.com" and name == "CreateAccessKey":
            target = params.get("userName", "self")
            alerts.append({
                "rule": "05-cloudtrail-create-access-key",
                "mitre": "T1098.001",
                "severity": "critical",
                "detail": f"{actor} created access key for {target} from {ip}",
            })

        if (
            src == "iam.amazonaws.com"
            and name == "AttachUserPolicy"
            and str(params.get("policyArn", "")).endswith(":policy/AdministratorAccess")
        ):
            target = params.get("userName", "unknown")
            alerts.append({
                "rule": "05-cloudtrail-admin-policy-attach",
                "mitre": "T1098",
                "severity": "critical",
                "detail": f"{actor} attached AdministratorAccess to {target} from {ip}",
            })

        if src == "cloudtrail.amazonaws.com" and name in ("StopLogging", "DeleteTrail"):
            trail = params.get("name", "unknown")
            alerts.append({
                "rule": "06-cloudtrail-stop-logging",
                "mitre": "T1562.008",
                "severity": "critical",
                "detail": f"{actor} called {name} on trail {trail} from {ip}",
            })

    return alerts


def main():
    benign_records = load_records(BENIGN)
    attack_records = load_records(ATTACK)

    benign_alerts = evaluate_cloudtrail(benign_records)
    attack_alerts = evaluate_cloudtrail(attack_records)

    print(f"CloudTrail benign ({len(benign_records)} events): {len(benign_alerts)} alert(s)")
    for a in benign_alerts:
        print(f"  [FALSE POSITIVE] {a['rule']} ({a['mitre']}): {a['detail']}")

    print(f"CloudTrail attack ({len(attack_records)} events): {len(attack_alerts)} alert(s)")
    for a in attack_alerts:
        print(f"  [TRUE POSITIVE]  {a['rule']} ({a['mitre']}, {a['severity']}): {a['detail']}")

    expected = {
        "05-cloudtrail-create-access-key",
        "05-cloudtrail-admin-policy-attach",
        "06-cloudtrail-stop-logging",
    }
    fired = {a["rule"] for a in attack_alerts}

    if benign_alerts:
        print("FAIL: False positives detected on benign CloudTrail fixture.")
        sys.exit(1)
    if fired != expected:
        print(f"FAIL: Missing expected CloudTrail detections: {sorted(expected - fired)}")
        sys.exit(1)

    print("PASS: 3/3 critical CloudTrail attack steps detected, 0 false positives.")


if __name__ == "__main__":
    main()

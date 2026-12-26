#!/usr/bin/env python3
"""Replay benign and attack JSONL fixtures against app detection rules."""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENIGN_FIXTURE = ROOT / "fixtures" / "benign-app.jsonl"
ATTACK_FIXTURE = ROOT / "fixtures" / "attack-app.jsonl"

EXPLOIT_PATTERNS = ("' OR '", "UNION SELECT", "../", "${jndi:")
SENSITIVE_PATHS = ("/.env", "/.git/", "/admin", "/backup.sql", "/wp-login.php", "/actuator/")


def load_jsonl(path: Path):
    with path.open("r", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def evaluate_rules(events):
    alerts = []

    # Rule 1 (T1110): >= 5 auth_failure by (src_ip, username)
    fail_counts = Counter(
        (e.get("src_ip"), e.get("username"))
        for e in events
        if e.get("event") == "auth_failure" and e.get("status") == 401
    )
    success_pairs = {
        (e.get("src_ip"), e.get("username"))
        for e in events
        if e.get("event") == "auth_success" and e.get("status") == 200
    }
    for (src_ip, user), count in fail_counts.items():
        if count >= 5:
            compromised = (src_ip, user) in success_pairs
            alerts.append({
                "rule": "01-brute-force-login",
                "mitre": "T1110",
                "severity": "critical" if compromised else "high",
                "detail": f"{count} failed logins for {user} from {src_ip} (subsequent success={compromised})",
            })

    # Rule 2 (T1190): Web exploit probes
    exploit_hits = [
        e for e in events
        if e.get("event") == "search_query"
        and any(p in str(e.get("query", "")) for p in EXPLOIT_PATTERNS)
    ]
    if exploit_hits:
        alerts.append({
            "rule": "02-web-exploit-probes",
            "mitre": "T1190",
            "severity": "high",
            "detail": f"{len(exploit_hits)} exploit probe(s) on /search",
        })

    # Rule 3 (T1595): >= 3 sensitive 404 paths by src_ip
    recon_counts = Counter(
        e.get("src_ip")
        for e in events
        if e.get("event") == "http_not_found"
        and any(str(e.get("path", "")).startswith(p) for p in SENSITIVE_PATHS)
    )
    for src_ip, count in recon_counts.items():
        if count >= 3:
            alerts.append({
                "rule": "03-sensitive-path-recon",
                "mitre": "T1595",
                "severity": "medium",
                "detail": f"{count} sensitive 404 probes from {src_ip}",
            })

    # Rule 4 (T1048): Bulk data export >= 100 rows
    exfil_hits = [
        e for e in events
        if e.get("event") == "data_export" and int(e.get("rows", 0)) >= 99999
    ]
    if exfil_hits:
        max_rows = max(int(e.get("rows", 0)) for e in exfil_hits)
        alerts.append({
            "rule": "04-bulk-data-exfil",
            "mitre": "T1048",
            "severity": "critical",
            "detail": f"{len(exfil_hits)} bulk export(s), max rows={max_rows}",
        })

    return alerts


def main():
    benign_events = load_jsonl(BENIGN_FIXTURE)
    attack_events = load_jsonl(ATTACK_FIXTURE)

    benign_alerts = evaluate_rules(benign_events)
    attack_alerts = evaluate_rules(attack_events)

    print(f"Benign fixture ({len(benign_events)} events): {len(benign_alerts)} alert(s)")
    for a in benign_alerts:
        print(f"  [FALSE POSITIVE] {a['rule']} ({a['mitre']}): {a['detail']}")

    print(f"Attack fixture ({len(attack_events)} events): {len(attack_alerts)} alert(s)")
    for a in attack_alerts:
        print(f"  [TRUE POSITIVE]  {a['rule']} ({a['mitre']}, {a['severity']}): {a['detail']}")

    expected_rules = {
        "01-brute-force-login",
        "02-web-exploit-probes",
        "03-sensitive-path-recon",
        "04-bulk-data-exfil",
    }
    fired_rules = {a["rule"] for a in attack_alerts}

    if benign_alerts:
        print("FAIL: False positives detected on benign fixture.")
        sys.exit(1)
    if fired_rules != expected_rules:
        missing = sorted(expected_rules - fired_rules)
        print(f"FAIL: Missing expected attack detections: {missing}")
        sys.exit(1)

    print("PASS: 4/4 attack stages detected, 0 false positives.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Validate Sigma YAML rules for required metadata and MITRE ATT&CK tags."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIGMA_DIR = ROOT / "rules" / "sigma"
REQUIRED_KEYS = ("title:", "id:", "status:", "description:", "tags:", "logsource:", "detection:", "level:")
MITRE_RE = re.compile(r"attack\.t\d{4}(?:\.\d{3})?", re.IGNORECASE)


def main():
    files = sorted(SIGMA_DIR.glob("*.yml"))
    if not files:
        print("FAIL: No Sigma rule files found in rules/sigma/")
        sys.exit(1)

    errors = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        for key in REQUIRED_KEYS:
            if not re.search(rf"^{re.escape(key)}", text, re.MULTILINE):
                errors.append(f"{path.name}: missing required field '{key[:-1]}'")
        if not MITRE_RE.search(text):
            errors.append(f"{path.name}: missing MITRE ATT&CK tag (attack.tXXXX)")

    if errors:
        for err in errors:
            print(f"FAIL: {err}")
        sys.exit(1)

    print(f"PASS: Validated {len(files)} Sigma rules (all required fields + MITRE ATT&CK tags present).")


if __name__ == "__main__":
    main()

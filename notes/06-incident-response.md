# Lab 6: Incident response timeline and NIST SP 800-61 runbooks

## Timeline correlation
- Ran `python3 scripts/build_incident_timeline.py` to merge 20 `demo-app` attack events and 4 `cloudtrail` attack events into a single 24-event chronological UTC timeline mapped to MITRE ATT&CK (`T1110`, `T1078`, `T1190`, `T1595`, `T1048`, `T1087.004`, `T1098.001`, `T1098`, `T1562.008`).
- Reviewed the 6-phase NIST SP 800-61 runbook (`runbooks/ir-01-compromised-account-and-iam.md`).

## Why disable keys and attach `Deny *` instead of deleting the IAM user
To immediately stop access while preserving forensic evidence, identity details, and audit history for investigation.

## Why revoking only `dev-contractor`'s key is not enough
Because the attacker also created a new access key for `prod-admin` (`T1098.001`). That credential provides an independent route back into AWS even after `dev-contractor` is disabled.

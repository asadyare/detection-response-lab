# Lab 5: Cloud detection on AWS CloudTrail

## Verification results
- `python3 scripts/test_cloudtrail_detections.py`: `PASS: 3/3 critical CloudTrail attack steps detected, 0 false positives.`
  - `05-cloudtrail-create-access-key` (`T1098.001`, `critical`): `dev-contractor` created an access key for `prod-admin` from `198.51.100.42`.
  - `05-cloudtrail-admin-policy-attach` (`T1098`, `critical`): `dev-contractor` attached `AdministratorAccess` to `dev-contractor`.
  - `06-cloudtrail-stop-logging` (`T1562.008`, `critical`): `dev-contractor` called `StopLogging` on `org-security-trail`.

## Why `cloudtrail:StopLogging` is critical and how to prevent it
It disables audit logging, allowing attackers to hide subsequent malicious activity and weaken incident investigation. Prevent it proactively with least-privilege IAM, an explicit IAM `Deny` on `cloudtrail:StopLogging` / `DeleteTrail`, and AWS Organizations Service Control Policies (SCPs).

## Persistence vs Privilege Escalation
- **Persistence (`CreateAccessKey`):** Creates new credentials (here on `prod-admin`) to maintain long-term access even if the original compromised credentials (`dev-contractor`) are revoked.
- **Privilege Escalation (`AttachUserPolicy`):** Attaches `AdministratorAccess`, expanding permissions to take control of additional AWS resources.

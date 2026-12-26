# Incident Response Runbook: Compromised App Account & AWS IAM Abuse (NIST SP 800-61)

## 1. Preparation
- Maintain structured JSON logging (`demo-app`, `nginx`), runtime syscall monitoring (`Falco`), and multi-region AWS CloudTrail protected by an SCP denying `StopLogging` and `DeleteTrail`.
- Keep break-glass IAM credentials offline and alert routing tested in Grafana / PagerDuty.

## 2. Detection and Analysis
- **Triggering alerts:**
  - `01-brute-force-login` (`T1110`): 8x `401` followed by `200` for `alice` from `172.19.0.1`.
  - `04-bulk-data-exfil` (`T1048`): 2,500-row export (`126,420` bytes).
  - `05-cloudtrail-create-access-key` (`T1098.001`): `dev-contractor` created an access key on `prod-admin`.
  - `05-cloudtrail-admin-policy-attach` (`T1098`): `AdministratorAccess` attached to `dev-contractor`.
  - `06-cloudtrail-stop-logging` (`T1562.008`): `StopLogging` called on `org-security-trail`.
- **Triage rule:** Preserve raw logs (`app.jsonl`, CloudTrail S3 bucket, container stdout) before mutating state so evidence is not destroyed.

## 3. Containment (Stop the bleeding first)
1. **App layer:** Revoke `alice` sessions/tokens, force password reset, and block offending source IP at the reverse proxy / WAF.
2. **AWS IAM layer:** Disable (do not immediately delete, to preserve forensic metadata) all access keys for `dev-contractor` AND the newly created access key on `prod-admin`; attach an explicit `Deny *` quarantine policy to `dev-contractor`.
3. **Audit trail:** Immediately re-enable `org-security-trail` (`aws cloudtrail start-logging --name org-security-trail`).

## 4. Eradication
- Detach unauthorized `AdministratorAccess` from `dev-contractor` and delete the rogue access key on `prod-admin`.
- Audit IAM for any other newly created users, roles, Lambda functions, or security group changes between `12:40:01Z` and containment.
- Rotate any secrets accessible to `alice` or `dev-contractor`.

## 5. Recovery
- Restore `alice` with MFA and least-privilege access; verify normal traffic on `/login` and `/export`.
- Confirm CloudTrail events are flowing again and Falco / Loki alerts are active.

## 6. Post-Incident Activity
- Add rate limiting and account lockout / MFA on `/login`.
- Enforce AWS Organizations SCP denying `cloudtrail:StopLogging` and `cloudtrail:DeleteTrail`.
- Add regression fixtures for any newly observed attacker TTPs to `fixtures/` and verify in CI.

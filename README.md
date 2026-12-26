# Detection and Response Lab

Hands-on detection engineering and incident response portfolio project (Stage 5 of my DevSecOps security roadmap). Every attack is executed strictly against my own local `127.0.0.1` Docker Compose lab or sanitized JSON fixtures, then paired with a detection rule, MITRE ATT&CK mapping, NIST SP 800-61 runbook, and automated CI replay tests.

```mermaid
flowchart LR
    A[Local Attacks on 127.0.0.1] --> B[JSON Logs: App, Nginx & CloudTrail]
    B --> C[Promtail -> Loki -> Grafana SIEM]
    C --> D[Sigma, LogQL & Falco Rules]
    D --> E[MITRE ATT&CK Timeline & IR Runbook]
    D --> F[SHA-Pinned GitHub Actions CI]
```

## MITRE ATT&CK Coverage

| Layer | Attack / Signal | MITRE ID | Detection Rule |
|---|---|---|---|
| App / Auth | 8x `401` then `200` for `alice` | `T1110` | `rules/sigma/01-brute-force-login.yml` + `rules/logql/alerts.yml` |
| App / Web | SQLi, path traversal, JNDI probes on `/search` | `T1190` | `rules/sigma/02-web-exploit-probes.yml` + `rules/logql/alerts.yml` |
| App / Web | Rapid `404` probes (`/.env`, `/.git/config`, `/admin`) | `T1595` | `rules/sigma/03-sensitive-path-recon.yml` + `rules/logql/alerts.yml` |
| App / Data | Bulk export (`2,500` rows / `126,420` bytes) | `T1048` | `rules/sigma/04-bulk-data-exfil.yml` + `rules/logql/alerts.yml` |
| Container Runtime | Shell spawned / `/etc/shadow` read in `lab-app-1` | `T1059.004`, `T1552.001` | `rules/falco/custom_container_rules.yaml` |
| AWS CloudTrail | `CreateAccessKey` on `prod-admin`, `AttachUserPolicy` (`AdministratorAccess`) | `T1098.001`, `T1098` | `rules/sigma/05-cloudtrail-iam-persistence-privesc.yml` |
| AWS CloudTrail | `StopLogging` on `org-security-trail` | `T1562.008` | `rules/sigma/06-cloudtrail-stop-logging.yml` |

## Repository Layout
- `lab/` — Local SIEM stack (Python JSON app, Nginx, Promtail, Loki, Grafana bound to `127.0.0.1`)
- `attacks/` — Controlled local traffic and 4-stage attack scripts targeting `127.0.0.1:8080`
- `fixtures/` — Captured benign and attack JSONL/JSON fixtures for true-positive and false-positive testing
- `rules/sigma/`, `rules/logql/`, `rules/falco/` — Vendor-neutral Sigma rules, Loki LogQL alerts, and custom Falco eBPF rules
- `scripts/` — Replay test runners, Sigma validator, and unified UTC incident timeline builder
- `runbooks/` — NIST SP 800-61 incident response playbook
- `notes/` — Lab write-ups (`01` through `06`)
- `.github/workflows/detection-ci.yml` — SHA-pinned CI gate validating rules and replaying fixtures on every PR

## Quickstart
```bash
# Run all detection-as-code validation and replay tests locally
python3 scripts/validate_sigma.py
python3 scripts/test_detections.py
python3 scripts/test_cloudtrail_detections.py
python3 scripts/build_incident_timeline.py
```

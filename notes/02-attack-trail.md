# Lab 2: Attacking the lab and capturing the log trail

## Fixtures captured
- `fixtures/benign-app.jsonl`: 9 normal baseline events (service start, valid logins, normal searches, 5-row export).
- `fixtures/attack-app.jsonl`: 20 attack events across 4 stages against `http://127.0.0.1:8080`.

## Key attack signals observed
- **Stage 1 (Brute force + compromise, MITRE `T1110`):** Eight consecutive `auth_failure` (401) events for `alice` within ~50ms, followed immediately by `auth_success` (200) from the same IP (`172.19.0.1`) and `hydra-lab-sim/1.0` user agent.
- **Stage 2 (Web exploit probes, MITRE `T1190`):** Four `search_query` events containing `' OR '1'='1`, `UNION SELECT`, `../../etc/passwd`, and `${jndi:ldap://...}` from `sqlmap/1.8`.
- **Stage 3 (Sensitive path recon, MITRE `T1595`):** Six rapid `http_not_found` (404) requests targeting `/admin`, `/.env`, `/.git/config`, `/wp-login.php`, `/backup.sql`, and `/actuator/env`.
- **Stage 4 (Bulk data exfiltration, MITRE `T1048`):** One `data_export` event on `/export` returning `2,500` rows (`126,420` bytes) vs `5` rows in normal traffic.

## Why keep both benign and attack fixtures
To validate that detection rules fire on real attack patterns (true positives) while confirming normal traffic does not trigger noisy alerts (false positives).

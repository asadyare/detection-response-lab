# Lab 3: Detection-as-Code with Sigma, LogQL, and MITRE ATT&CK

## Verification results
- `python3 scripts/test_detections.py`: `PASS: 4/4 attack stages detected, 0 false positives.`
  - `01-brute-force-login` (`T1110`, `critical`): 8 failed logins for `alice` from `172.19.0.1` followed by `auth_success`.
  - `02-web-exploit-probes` (`T1190`, `high`): 4 exploit probes on `/search`.
  - `03-sensitive-path-recon` (`T1595`, `medium`): 6 sensitive 404 probes from `172.19.0.1`.
  - `04-bulk-data-exfil` (`T1048`, `critical`): 1 bulk export (`2,500` rows).
- Verified `sum by (src_ip, username) (count_over_time({job="app"} | json | event="auth_failure" [30m])) >= 5` live in Grafana Explore, plotting `{src_ip="172.19.0.1", username="alice"}` at `8`.

## Why Sigma alongside LogQL
Sigma provides vendor-neutral detection rules that can be converted for different SIEM platforms. LogQL implements detections specifically in Loki. Together, they provide portability and practical execution.

## Why behaviour-based detection beats user-agent matching
Behaviour-based detection identifies suspicious activity through patterns and thresholds, making it harder to evade. User-agent strings can easily be spoofed or changed by attackers.

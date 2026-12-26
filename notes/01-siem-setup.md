# Lab 1: Local SIEM and structured logging

## Stack verification
- Started 5 containers bound strictly to `127.0.0.1`: `app` (Python JSON logger), `nginx` (`127.0.0.1:8080`), `promtail`, `loki` (`127.0.0.1:3100`), and `grafana` (`127.0.0.1:3000`).
- Sent baseline traffic (`/health`, `/login`, `/search?q=invoice`), confirmed Loki labels `["app","nginx"]`, and queried `{job=~"app|nginx"} | json` in Grafana Explore (6 events returned).

## Why structured JSON instead of plain text
JSON logs are machine-readable, consistent, and easier to search, filter, analyse, and automate during security investigations without brittle regex parsing.

## Pipeline roles
- **Promtail:** Collects logs from files and forwards them to Loki with labels.
- **Loki:** Stores log streams and indexes their labels (not full text), keeping storage lightweight while allowing LogQL queries (`| json` parses fields at query time).
- **Grafana:** Visualises logs through Explore and dashboards and supports monitoring and alerting.

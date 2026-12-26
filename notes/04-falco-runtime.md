# Lab 4: Runtime container detection with Falco

## Validation and live eBPF results
- Validated `rules/falco/custom_container_rules.yaml` with `falcosecurity/falco:0.39.2`: `/etc/falco/custom_container_rules.yaml: Ok`.
- Ran Falco live with `engine.kind=modern_ebpf` on WSL2 kernel `6.6.114.1` (`0` syscall drops) while executing `sh -c 'id; cat /etc/shadow'` inside `lab-app-1`:
  - `Warning`: `Unexpected shell spawned in container` (`container=lab-app-1`, `proc=sh`).
  - `Critical`: `Sensitive credential file read inside container` (`container=lab-app-1`, `file=/etc/shadow`, `proc=cat`) — caught even though non-root `uid=10001` received `Permission denied`.
- Real-world tuning observation: Docker Desktop's `kind-registry-mirror` healthcheck (`sh -c wget ...`) triggered 3 `Warning` + 3 `Notice` alerts, showing why production Falco rules need explicit container/image allowlist exceptions to prevent alert fatigue.

## What Falco catches that app and Nginx logs miss
Falco detects suspicious system-level activity, such as shell execution inside containers, unexpected file access, privilege escalation, and access to sensitive host paths.

## Why validate Falco rules in CI
To catch syntax errors and invalid rule configurations before deployment, preventing broken detections and reducing the risk of monitoring gaps in Kubernetes.

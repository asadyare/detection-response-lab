#!/usr/bin/env bash
set -euo pipefail
TARGET="http://127.0.0.1:8080"

echo "[benign] Running normal baseline traffic against $TARGET..."
curl -s "$TARGET/health" > /dev/null
curl -s -X POST "$TARGET/login" -H "Content-Type: application/json" -d '{"username":"alice","password":"LabPass2026!"}' > /dev/null
curl -s -X POST "$TARGET/login" -H "Content-Type: application/json" -d '{"username":"bob","password":"DevSecOps2026!"}' > /dev/null
for q in invoice quarterly-report status; do
  curl -s "$TARGET/search?q=$q" > /dev/null
done
curl -s "$TARGET/export?rows=5" > /dev/null
echo "[benign] Done (7 normal requests)."

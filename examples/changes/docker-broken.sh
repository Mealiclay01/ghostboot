#!/bin/sh
# An update that looks fine (the script ends without an error) but leaves the
# container crashing. The report must say so.
set -e
cd /opt/n8n
sed -i 's|restart: unless-stopped|restart: unless-stopped\n    entrypoint: ["sh", "-c", "sleep 2; exit 1"]|' compose.yaml
docker compose up -d

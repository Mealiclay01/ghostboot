#!/bin/sh
# The usual Docker update: new tag, pull, recreate.
# Needs: --images n8nio/n8n
set -e
cd /opt/n8n
sed -i 's|n8nio/n8n:.*|n8nio/n8n:2.50.20|' compose.yaml
docker compose pull -q
docker compose up -d

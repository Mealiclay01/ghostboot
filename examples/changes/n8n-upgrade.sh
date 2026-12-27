#!/bin/sh
# Major n8n upgrade: 1.123 to 2.50. Both versions are already installed in /opt.
set -e
systemctl stop n8n
ln -sfn /opt/n8n-2.50.20 /opt/n8n

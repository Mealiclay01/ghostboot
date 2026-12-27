#!/bin/sh
# Installs the waiting system updates. Needs --packages.
set -e
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
apt-get update -q
apt-get -yq upgrade

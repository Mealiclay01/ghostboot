#!/bin/sh
# A real one: system updates plus a web server. Needs --packages.
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get -yq upgrade
apt-get install -yq --no-install-recommends nginx-light

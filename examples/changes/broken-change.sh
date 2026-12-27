#!/bin/sh
# Fails halfway, like an update that needs a missing file.
cp /opt/new-version/app /usr/local/bin/app
exit 3

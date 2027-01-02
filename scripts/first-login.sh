#!/usr/bin/env bash
# Display the initial link again without creating a user or resetting any password.
set -Eeuo pipefail
cd /opt/keenetic-webpanel
exec runuser -u keenetic-webpanel -- bash -c '
    set -eau
    source /etc/keenetic-webpanel.env
    exec .venv/bin/python -B manage.py first_login
'

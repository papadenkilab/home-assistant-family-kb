#!/bin/sh
# Family KB entrypoint. DB and exports live in the add-on /data volume,
# which is included in Home Assistant backups.
mkdir -p /data/export
exec python3 /app/server.py

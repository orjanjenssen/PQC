#!/bin/sh
# Starter demo-labben (simulerte enheter) og appen i samme container.
set -e
python -m demo.lab &
exec uvicorn app.main:app --host 0.0.0.0 --port 8080 --proxy-headers --no-server-header

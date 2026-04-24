#!/usr/bin/env bash
set -euo pipefail

PORT="${PORT:-3000}"
exec python3 server.py

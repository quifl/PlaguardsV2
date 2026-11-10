#!/usr/bin/env bash
# One-script setup + run for PlaguardsV2 (Linux/Mac).
# Prefers Docker (docker compose) if available; falls back to a local
# Python virtual environment + gunicorn otherwise. Either way, ends with
# the dashboard reachable at http://localhost:8000, listening on this computer only unless
# PLAGUARDSV2_BIND and PLAGUARDSV2_ACCESS_TOKEN say otherwise.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

# Where the dashboard listens: PLAGUARDSV2_BIND from the environment or .env, else this computer only.
# Anything else needs PLAGUARDSV2_ACCESS_TOKEN too: the server refuses to start without it.
setting() {
    local value="${!1:-}"
    if [ -z "$value" ] && [ -f .env ]; then
        value="$(grep -E "^[[:space:]]*$1[[:space:]]*=" .env | head -n1 | cut -d= -f2- | tr -d '[:space:]' || true)"
    fi
    printf '%s' "${value:-$2}"
}
BIND="$(setting PLAGUARDSV2_BIND 127.0.0.1:8000)"
URL="http://localhost:${BIND##*:}"

if [ ! -f .env ]; then
    cp .env.example .env
    echo "Created .env from .env.example - edit it later to add threat-intel API keys (optional)."
fi

open_browser() {
    if command -v xdg-open >/dev/null 2>&1; then xdg-open "$1" >/dev/null 2>&1 || true
    elif command -v open >/dev/null 2>&1; then open "$1" >/dev/null 2>&1 || true
    fi
}

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    # The compose file publishes the container's port on 127.0.0.1:8000 only.
    URL="http://localhost:8000"
    echo "Docker detected - building and starting PlaguardsV2 in a container..."
    docker compose up --build -d
    sleep 3
else
    echo "Docker not found - setting up a local Python environment instead..."
    if ! command -v python3 >/dev/null 2>&1; then
        echo "python3 was not found on PATH. Install Python 3.11+ or Docker, then re-run this script." >&2
        exit 1
    fi

    if [ ! -d .venv ]; then
        python3 -m venv .venv
    fi
    ./.venv/bin/pip install --quiet --upgrade pip
    ./.venv/bin/pip install --quiet -r requirements.txt

    mkdir -p data
    echo "Starting PlaguardsV2 with gunicorn on $URL ..."
    ./.venv/bin/gunicorn -b "$BIND" -w 2 --daemon wsgi:app
    sleep 3
fi

open_browser "$URL"
echo "PlaguardsV2 is running at $URL"

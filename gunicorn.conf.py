"""Gunicorn settings. Gunicorn reads this file from the working directory, with
or without -c, so `gunicorn wsgi:app` and the Docker image both pick it up.

Precedence in gunicorn: this file, then GUNICORN_CMD_ARGS, then the command
line. A `--timeout` on the command line therefore beats everything below,
which is why the Dockerfile and install.sh leave it out.
"""
import os

from plaguardsv2.GuardModules.PlagConfig import worker_timeout_seconds

# This computer only, unless PLAGUARDSV2_BIND says otherwise (the app then refuses to start without
# PLAGUARDSV2_ACCESS_TOKEN). The Dockerfile and install.sh leave -b out so this is the one place.
bind = os.environ.get("PLAGUARDSV2_BIND") or "127.0.0.1:8000"

# A worker silent for longer than this is killed mid-request; a batch upload
# near the documented caps (200 files, 5 MB each) can take minutes. Set
# PLAGUARDSV2_WORKER_TIMEOUT (seconds, 0 turns the kill off) to change it. It
# must exceed PLAGUARDSV2_REQUEST_BUDGET_SECONDS (default 240).
timeout = worker_timeout_seconds()

# Pinned to a patch release of the Debian 12 slim image. For a reproducible build pin the digest too:
# FROM python:3.12.10-slim-bookworm@sha256:<digest from `docker buildx imagetools inspect`>
FROM python:3.12.10-slim-bookworm

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# The server runs as an unprivileged user. The data folder is the one place it writes; when it is a
# bind mount on Linux, give that folder to uid 10001 (chown 10001 data).
RUN useradd --system --uid 10001 --home-dir /app plaguards \
    && mkdir -p /app/data \
    && chown -R plaguards /app/data
USER plaguards

ENV PLAGUARDSV2_DB=/app/data/plaguardsv2.db \
    MPLCONFIGDIR=/tmp/matplotlib
VOLUME ["/app/data"]
EXPOSE 8000

# The probe bounds its own wait (urlopen timeout), so Docker's check timeout option is left out.
HEALTHCHECK --interval=30s --start-period=20s --retries=3 \
  CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"

# The worker timeout comes from gunicorn.conf.py (PLAGUARDSV2_WORKER_TIMEOUT, default 300 s).
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "2", "wsgi:app"]

FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/data
VOLUME ["/app/data"]

ENV PLAGUARDSV2_DB=/app/data/plaguardsv2.db
EXPOSE 8000

# The worker timeout comes from gunicorn.conf.py (PLAGUARDSV2_WORKER_TIMEOUT, default 300 s).
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "2", "wsgi:app"]

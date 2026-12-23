# Pulse v0.4.0 — production image.
#
# Runs the Flask app under gunicorn against wsgi.py so migrations, table
# creation and the scheduler bootstrap all happen on import (D3): the v0.3.2
# image ran `python app.py`, so behind any real WSGI server the database was
# never initialised.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PULSE_HOST=0.0.0.0 \
    PULSE_PORT=8080 \
    PULSE_ENGINE_ENABLED=1

WORKDIR /app

# iputils-ping gives the IPAM scanner and ping monitors their fast path; curl is
# used by the healthcheck. Both are tiny next to the Python base image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping curl \
    && rm -rf /var/lib/apt/lists/*

# Dependencies first: this layer is cached until requirements.txt changes (A7).
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY pulse ./pulse
COPY templates ./templates
COPY static ./static
COPY wsgi.py ./

# SQLite lives on a named volume so `docker compose down` keeps the data.
RUN mkdir -p /app/instance \
    && adduser --disabled-password --gecos "" --uid 10001 pulse \
    && chown -R pulse:pulse /app
USER pulse

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PULSE_PORT}/healthz" || exit 1

CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "8", \
     "--timeout", "120", "--access-logfile", "-", "--error-logfile", "-", \
     "wsgi:app"]

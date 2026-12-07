# LynkAuth — small self-hosted OIDC provider.
#
# The image runs as an unprivileged user (uid/gid 10001) and keeps all mutable
# state in /app/data plus /app/config.json, so both can be mounted.
FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    LYNKAUTH_CONFIG=/app/config.json \
    LYNKAUTH_HOST=0.0.0.0 \
    LYNKAUTH_PORT=2501

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend ./backend
COPY frontend ./frontend
COPY licenses ./licenses
COPY scripts ./scripts
COPY main.py README.md LICENSE config.json ./

RUN groupadd --gid 10001 lynkauth \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin lynkauth \
    && mkdir -p /app/data \
    && chown -R 10001:10001 /app

USER 10001:10001

EXPOSE 2501
VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import os,urllib.request; port=os.environ.get('LYNKAUTH_PORT','2501'); urllib.request.urlopen('http://127.0.0.1:'+port+'/api/public/health', timeout=3)"]

CMD ["python", "main.py"]

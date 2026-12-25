# ATREI egress gateway image: scope-enforcing HTTP/CONNECT proxy + DNS resolver.
# Built by `atrei runtime build` or scripts/build-images.sh from the repository root.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp

WORKDIR /opt/atrei
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && useradd --system --uid 10001 --home-dir /tmp --shell /usr/sbin/nologin atrei \
    && mkdir -p /etc/atrei /var/log/atrei

USER 10001:10001
EXPOSE 3128/tcp 53/udp 53/tcp

HEALTHCHECK --interval=2s --timeout=2s --start-period=2s --retries=20 \
    CMD ["python", "-c", "import socket; s = socket.create_connection(('127.0.0.1', 3128), 2); s.close()"]

ENTRYPOINT ["python", "-m", "atrei.gateway"]
CMD ["--config", "/opt/atrei/gateway.json"]

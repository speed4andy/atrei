# Sandboxed ATREI worker image: Python stdlib worker + baseline recon binaries.
# Built by `atrei runtime build` or scripts/build-images.sh from the repository root.
FROM projectdiscovery/httpx:latest AS httpx
FROM projectdiscovery/katana:latest AS katana
FROM projectdiscovery/subfinder:latest AS subfinder
FROM projectdiscovery/nuclei:latest AS nuclei

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl bind9-dnsutils nmap proxychains4 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /tmp --shell /usr/sbin/nologin atrei \
    && mkdir -p /opt/atrei \
    && chmod 755 /opt/atrei

COPY --from=httpx /usr/local/bin/httpx /usr/local/bin/httpx
COPY --from=katana /usr/local/bin/katana /usr/local/bin/katana
COPY --from=subfinder /usr/local/bin/subfinder /usr/local/bin/subfinder
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY docker/worker/worker.py /opt/atrei/worker.py
COPY docker/worker/nmap-proxied.sh /opt/atrei/nmap-proxied
COPY docker/worker/tlscheck.py /opt/atrei/tlscheck
COPY docker/worker/nuclei-templates /opt/atrei/nuclei-templates
RUN chmod 755 /usr/local/bin/httpx /usr/local/bin/katana /usr/local/bin/subfinder \
    /usr/local/bin/nuclei /opt/atrei/worker.py /opt/atrei/nmap-proxied /opt/atrei/tlscheck \
    && chmod -R a+rX /opt/atrei/nuclei-templates

USER 10001:10001
WORKDIR /tmp

ENTRYPOINT ["python3", "/opt/atrei/worker.py"]

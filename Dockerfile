FROM python:3.12-slim-bookworm

ARG TARGETARCH
ARG GITLEAKS_VERSION=8.30.1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/backend \
    GHEI_HOST=0.0.0.0 \
    GHEI_PORT=8000 \
    GHEI_ROOT_DIR=/app

WORKDIR /app

# Install minimal runtime deps + verified Gitleaks binary, then remove curl
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && ARCH="${TARGETARCH}" \
    && if [ -z "${ARCH}" ]; then \
         case "$(uname -m)" in \
           x86_64|amd64)  ARCH="amd64" ;; \
           aarch64|arm64) ARCH="arm64" ;; \
           *)             echo "Unsupported host arch: $(uname -m)" && exit 1 ;; \
         esac; \
       fi \
    && case "${ARCH}" in \
         amd64) GL_ARCH="linux_x64" ;; \
         arm64) GL_ARCH="linux_arm64" ;; \
         *)     echo "Unsupported TARGETARCH: ${ARCH}" && exit 1 ;; \
       esac \
    && GL_TAR="gitleaks_${GITLEAKS_VERSION}_${GL_ARCH}.tar.gz" \
    && curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${GL_TAR}" -o "/tmp/${GL_TAR}" \
    && curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" -o /tmp/checksums.txt \
    && cd /tmp \
    && grep "${GL_TAR}" checksums.txt | sha256sum -c - \
    && tar -xzf "/tmp/${GL_TAR}" -C /usr/local/bin gitleaks \
    && chmod 0755 /usr/local/bin/gitleaks \
    && rm -f "/tmp/${GL_TAR}" /tmp/checksums.txt \
    && apt-get purge -y --auto-remove curl \
    && gitleaks version

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY backend /app/backend
COPY frontend /app/frontend
COPY config /app/config
COPY scripts /app/scripts

RUN groupadd -r -g 10001 ghei \
    && useradd -r -u 10001 -g ghei -d /app -s /sbin/nologin ghei \
    && mkdir -p /app/data \
    && chown -R ghei:ghei /app

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "172.16.0.0/12,127.0.0.1"]

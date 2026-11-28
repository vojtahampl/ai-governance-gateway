# Build stage — install dependencies and the app package
ARG APP_VERSION=dev
# Digest-pinned base (GAP-ISO: a tag alone lets the contents move without a
# repo change). Dependabot proposes digest bumps; CI image-scan gates them.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder

WORKDIR /build

RUN pip install --upgrade pip setuptools wheel

# Zavislosti z locku, s vynucenymi hashi. Drive se instalovalo `pip install .`
# nad `>=` rozsahy, takze kazdy build stahl jine verze a "nasazene == testovane"
# nebylo cim dolozit. --require-hashes navic znemozni podstrceni jineho artefaktu
# pod tou samou verzi.
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

# Samotna aplikace az potom a bez reseni zavislosti — ty urcuje vylucne lock.
COPY pyproject.toml .
COPY app ./app
RUN pip install --no-cache-dir --no-deps .
# Runtime stage — minimal image with installed packages + source
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

WORKDIR /app

# Bezpecnostni aktualizace zakladniho image. Bez nich nesl image znama a
# OPRAVITELNA CVE systemovych balicku (openssl, libpcre2) — tedy presne to, co
# sken image blokuje.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Non-root user for security
RUN groupadd -r gateway && useradd -r -g gateway gateway

# Copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# Bake version from git tag into the image
ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION}

# OCI image metadata. `source` wires the published image back to its repository
# (GHCR surfaces it on the package page and links provenance/SBOM to it).
LABEL org.opencontainers.image.source="https://github.com/vojtahampl/ai-governance-gateway" \
      org.opencontainers.image.description="Self-hosted AI governance gateway: OpenAI-compatible proxy with cost governance, EU/CZ DLP, tamper-evident audit trail and compliance tooling" \
      org.opencontainers.image.licenses="Apache-2.0"

# Copy application source and runtime files
COPY app/ ./app/
COPY migrations/ ./migrations/
COPY scripts/ ./scripts/
COPY alembic.ini .
COPY docker-entrypoint.sh .

# Runtime image balicky neinstaluje, takze pip (ani setuptools/wheel) v nem byt
# nemusi. Dva duvody: pip s sebou vendoruje vlastni kopie knihoven
# (`pip/_vendor/urllib3`, `pip/_vendor/msgpack`), ktere nesly znama CVE a sken
# image na nich spravne padal; a image, ktery neumi instalovat, se da zneuzit
# o neco hur.
#
# Overeni pinu uz nepouziva `pip freeze`, ale `importlib.metadata` ze standardni
# knihovny — viz scripts/verify_image_pins.py.
RUN python -m pip uninstall -y pip setuptools wheel 2>/dev/null || true; \
    rm -rf /usr/local/lib/python3.12/site-packages/pip \
           /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
           /usr/local/lib/python3.12/site-packages/setuptools \
           /usr/local/lib/python3.12/site-packages/setuptools-*.dist-info \
           /usr/local/lib/python3.12/site-packages/pkg_resources \
           /usr/local/lib/python3.12/site-packages/wheel \
           /usr/local/lib/python3.12/site-packages/wheel-*.dist-info \
           /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12 \
           /usr/local/bin/wheel

# Adresar pro checkpointy musi vzniknout UZ V IMAGI a patrit uzivateli gateway:
# Docker z nej pak zdedi vlastnictvi pri vytvoreni pojmenovaneho volume. Jinak by
# volume patril rootovi a aplikace (bezi jako gateway) by do nej nezapsala —
# externi kotva by tise neexistovala.
RUN mkdir -p /var/lib/gateway && chown gateway:gateway /var/lib/gateway

RUN chown -R gateway:gateway /app && chmod +x /app/docker-entrypoint.sh
USER gateway

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

ENTRYPOINT ["/app/docker-entrypoint.sh"]
# JEDEN worker zamerne: purge, checkpointy externi kotvy i alerty bezi
# in-process a druhy worker by je zdvojil (viz README a docs/HA.md). Horizontalni
# skalovani se dela replikami za load balancerem, ne workery uvnitr kontejneru.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]

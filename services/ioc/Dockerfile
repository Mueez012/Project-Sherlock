# syntax=docker/dockerfile:1
# IOC Hunter's HTTP service, including the browser runtime for provider lookups.
#
# Layers go from rarely changed to often changed, so a code change rebuilds in seconds without downloading:
#   1. Python dependencies, from pyproject.toml only (uv, with a build cache that keeps finished downloads even
#      when a build fails halfway, plus a long timeout and retries for slow connections).
#   2. Chromium and its system libraries.
#   3. The code itself, installed without dependencies and without network.
FROM python:3.12-slim-bookworm

COPY --from=ghcr.io/astral-sh/uv:0.13.0 /uv /usr/local/bin/uv

ENV PYTHONUNBUFFERED=1 \
    IOC_HUNTER_STORE=/data \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    UV_SYSTEM_PYTHON=1 \
    UV_LINK_MODE=copy \
    UV_HTTP_TIMEOUT=300 \
    UV_HTTP_RETRIES=10

WORKDIR /app

# 1. Dependencies only; re-runs only when pyproject.toml changes.
COPY pyproject.toml ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install -r pyproject.toml --extra extraction --extra browser --extra mcp --extra api "setuptools>=68"

# 1b. The SecureBERT step after the IOC graph (POST /v1/encode): CPU-only torch (small, runs anywhere), then
#     transformers. The model itself is not in the image: compose mounts it at /models/securebert-base.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --index-url https://download.pytorch.org/whl/cpu "torch==2.14.1" \
    && uv pip install "transformers==5.19.0"
ENV IOC_ENCODER_MODEL=/models/securebert-base IOC_ENCODER_DEVICE=cpu

# 2. Chromium and its system libraries (Bookworm has the ones Playwright's installer supports). Playwright's own
#    Node needs libatomic1 before it can run at all (since Playwright 1.65), so that one goes in first. Like the
#    packages --with-deps installs, it follows Bookworm's security updates instead of a fixed version.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/* \
    && playwright install --with-deps chromium \
    && chmod -R a+rx /ms-playwright

# 3. The code; setuptools (pyproject.toml's build backend) came with step 1, so this needs no network.
COPY ioc_hunter ./ioc_hunter
RUN uv pip install --no-deps --no-build-isolation .

RUN useradd --create-home --uid 10001 ioc \
    && mkdir -p /data \
    && chown ioc:ioc /data

USER ioc
EXPOSE 8002

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8002/health', timeout=4)"]

CMD ["uvicorn", "ioc_hunter.http_api:app", "--host", "0.0.0.0", "--port", "8002"]

# Raivana: zero-setup local evaluation image.
#
#   docker build -t raivana .
#   docker run --rm --network none raivana demo                          # offline, no API key
#   docker run --rm -p 127.0.0.1:8000:8000 raivana                       # web UI on http://127.0.0.1:8000
#
# The image contains the offline engine, the web UI, the Cedar verifier (cedarpy) and the
# OPA CLI for Rego verification. No API key is baked in; without one, Raivana runs offline.
# Add Bedrock or Vertex support with:  docker build --build-arg EXTRAS=llm,server,verify,bedrock -t raivana .

FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE PATENTS.md ./
COPY src ./src
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.12-slim
ARG TARGETARCH
ARG EXTRAS=llm,server,verify
ARG OPA_VERSION=1.23.0
ARG OPA_SHA256_AMD64=5a3fe2aee94c370a5cdf59acca2101e2a48ae17d2cf911d45f0af6cdd3fe4e6a
ARG OPA_SHA256_ARM64=488a597d39a09eb2909663f75d6ab918bcf38cd31a67c4475eb73313938fbd6b

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    RAIVANA_HOME=/home/raivana/.raivana

# OPA static binary, pinned and checksum-verified (used by `raivana verify` for Rego).
ADD https://openpolicyagent.org/downloads/v${OPA_VERSION}/opa_linux_${TARGETARCH}_static /usr/local/bin/opa
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) sum="${OPA_SHA256_AMD64}" ;; \
      arm64) sum="${OPA_SHA256_ARM64}" ;; \
      *) echo "unsupported arch ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    echo "${sum}  /usr/local/bin/opa" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/opa

COPY --from=build /dist/*.whl /tmp/
RUN whl="$(ls /tmp/raivana-*.whl)" \
    && pip install "${whl}[${EXTRAS}]" \
    && rm -f /tmp/*.whl \
    && useradd --create-home --uid 10001 raivana

USER raivana
WORKDIR /work
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2)" || exit 1

ENTRYPOINT ["raivana"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]

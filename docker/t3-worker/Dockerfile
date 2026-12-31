# syntax=docker/dockerfile:1.7
# MIT-NC (MIT Non-Commercial) License — see top-level LICENSE.
# t3-worker: Hardened, non-root T3 Code agent worker container.
# Zero secrets or tailnet-specific configuration are baked into this image.

# Supply-chain base image ARGs (H-11):
# Pin these to immutable @sha256:... digests in CI/Renovate or via --build-arg, e.g.:
#   BASE_NODE_IMAGE=node:22-bookworm-slim@sha256:<digest>
#   BASE_DEBIAN_IMAGE=debian:bookworm-slim@sha256:<digest>
ARG BASE_NODE_IMAGE=node:22-bookworm-slim
ARG BASE_DEBIAN_IMAGE=debian:bookworm-slim

FROM ${BASE_NODE_IMAGE} AS node-runtime

FROM ${BASE_DEBIAN_IMAGE}

ARG T3_VERSION=0.1.17
ARG T3_SHA256_X64=bf4f5fb427ccc44d980f67884252febc8f34f5902ac07734c1cac2b2b33f332e
# Alias for amd64 (takes precedence over T3_SHA256_X64 when set, e.g. for custom T3_VERSION overrides)
ARG T3_SHA256_AMD64=
ARG T3_SHA256_ARM64=16e3f22dcad0a3263d8c8908961ab085a7ccdfcbc69abd9400f262a7def0f931
# H-11: Build FAILS if T3_VERSION lacks a matching pinned SHA256 digest unless T3_ALLOW_UNPINNED=1
ARG T3_ALLOW_UNPINNED=0
ARG T3_RELEASE_BASE_URL=https://github.com/pingdotgg/t3code/releases/download

# Optional provider CLI build arguments with explicit version pins (H-11; credentials NEVER baked in)
# For Antigravity (`agy`) and Muse (`muse`), mount host binaries + config at runtime (see README.md).
ARG INSTALL_CLAUDE=false
ARG CLAUDE_CODE_VERSION=1.0.35
ARG INSTALL_CODEX=false
ARG CODEX_VERSION=0.25.0
ARG INSTALL_OPENCODE=false
ARG OPENCODE_VERSION=0.3.133

ARG WORKER_UID=1000
ARG WORKER_GID=1000

# Licensed under MIT-NC (MIT Non-Commercial); see top-level LICENSE.
LABEL org.opencontainers.image.title="t3-worker" \
      org.opencontainers.image.description="Hardened non-root T3 Code worker container for t3-hub" \
      org.opencontainers.image.source="https://github.com/red4711/t3-hub" \
      org.opencontainers.image.licenses="LicenseRef-MIT-NC" \
      org.opencontainers.image.version="${T3_VERSION}"

# Copy Node.js 22 runtime (node/npm/npx) from official node:22-bookworm-slim stage
COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

# Core runtime tools required by T3 Code and coding agents
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        git \
        jq \
        openssh-client \
        procps \
        python3 \
        python3-venv \
        ripgrep \
        tar \
    && rm -rf /var/lib/apt/lists/*

# Install pinned T3 Code binary with mandatory pinned SHA-256 digest verification (H-11)
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN set -eu; \
    dpkg_arch="$(dpkg --print-architecture)"; \
    case "$dpkg_arch" in \
      amd64) t3_arch="x64"; pinned_sha="${T3_SHA256_AMD64:-${T3_SHA256_X64}}" ;; \
      arm64) t3_arch="arm64"; pinned_sha="${T3_SHA256_ARM64}" ;; \
      *) echo "Unsupported architecture: ${dpkg_arch}" >&2; exit 1 ;; \
    esac; \
    if [ "${T3_ALLOW_UNPINNED}" != "1" ] && [ -z "${pinned_sha}" ]; then \
      echo "ERROR: Missing pinned T3_SHA256_AMD64/T3_SHA256_X64 or T3_SHA256_ARM64 digest for T3_VERSION=${T3_VERSION} (pass matching digest ARG or set T3_ALLOW_UNPINNED=1)" >&2; \
      exit 1; \
    fi; \
    archive="t3-${T3_VERSION}-linux-${t3_arch}.tar.gz"; \
    tmp_dir="$(mktemp -d)"; \
    trap 'rm -rf "$tmp_dir"' EXIT; \
    curl -fsSL "${T3_RELEASE_BASE_URL}/v${T3_VERSION}/SHA256SUMS" -o "${tmp_dir}/SHA256SUMS"; \
    upstream_sha="$(awk -v target="${archive}" '$2 == target || $2 == "*" target { print $1; exit }' "${tmp_dir}/SHA256SUMS")"; \
    printf '%s' "$upstream_sha" | grep -Eq '^[0-9a-f]{64}$' || { \
      echo "ERROR: Invalid or missing SHA256SUMS entry for ${archive}" >&2; exit 1; \
    }; \
    if [ "${T3_ALLOW_UNPINNED}" != "1" ]; then \
      test "$upstream_sha" = "$pinned_sha" || { \
        echo "ERROR: Upstream SHA256SUMS (${upstream_sha}) does not match pinned digest (${pinned_sha}) for T3_VERSION=${T3_VERSION} (provide updated digest ARG or set T3_ALLOW_UNPINNED=1)" >&2; \
        exit 1; \
      }; \
    fi; \
    curl -fsSL "${T3_RELEASE_BASE_URL}/v${T3_VERSION}/${archive}" -o "${tmp_dir}/${archive}"; \
    actual_sha="$(sha256sum "${tmp_dir}/${archive}" | cut -d' ' -f1)"; \
    test "$actual_sha" = "$upstream_sha" || { \
      echo "SHA-256 verification failed for ${archive}: got ${actual_sha}, expected ${upstream_sha}" >&2; exit 1; \
    }; \
    if [ "${T3_ALLOW_UNPINNED}" != "1" ]; then \
      test "$actual_sha" = "$pinned_sha" || { \
        echo "Pinned SHA-256 verification failed for ${archive}: got ${actual_sha}, expected ${pinned_sha}" >&2; exit 1; \
      }; \
    fi; \
    mkdir -p "/opt/t3/versions/${T3_VERSION}"; \
    tar -xzf "${tmp_dir}/${archive}" -C "/opt/t3/versions/${T3_VERSION}" --strip-components=1; \
    printf '%s\n' "${T3_VERSION}" > "/opt/t3/versions/${T3_VERSION}/.install-complete"; \
    ln -sf "/opt/t3/versions/${T3_VERSION}/t3" /usr/local/bin/t3; \
    /usr/local/bin/t3 --version

# Optional provider CLIs installed at build time with pinned versions and --ignore-scripts (H-11).
# Each enabled CLI is smoke-checked with --version at build time so missing postinstall artifacts fail fast.
RUN set -eu; \
    if [ "${INSTALL_CLAUDE}" = "true" ]; then \
      test -n "${CLAUDE_CODE_VERSION}"; \
      npm install -g --ignore-scripts "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}"; \
      claude --version; \
    fi; \
    if [ "${INSTALL_CODEX}" = "true" ]; then \
      test -n "${CODEX_VERSION}"; \
      npm install -g --ignore-scripts "@openai/codex@${CODEX_VERSION}"; \
      codex --version; \
    fi; \
    if [ "${INSTALL_OPENCODE}" = "true" ]; then \
      test -n "${OPENCODE_VERSION}"; \
      npm install -g --ignore-scripts "opencode-ai@${OPENCODE_VERSION}"; \
      opencode --version; \
    fi; \
    npm cache clean --force

# Create unprivileged worker user (UID 1000 / GID 1000) and mount points
RUN groupadd --gid "${WORKER_GID}" worker \
    && useradd --uid "${WORKER_UID}" --gid "${WORKER_GID}" --create-home --shell /bin/bash worker \
    && mkdir -p \
        /home/worker/.t3/userdata \
        /home/worker/.local/bin \
        /home/worker/.gemini \
        /home/worker/.config/antigravity \
        /home/worker/.config/muse \
        /home/worker/.claude \
        /home/worker/.codex \
        /home/worker/.config/opencode \
        /workspace \
        /usr/local/lib/t3-worker \
    && chown -R "${WORKER_UID}:${WORKER_GID}" /home/worker /workspace

COPY --chmod=0755 scrub-logs.mjs /usr/local/lib/t3-worker/scrub-logs.mjs
COPY --chmod=0755 entrypoint.sh /usr/local/bin/entrypoint.sh

ENV HOME=/home/worker \
    PATH=/home/worker/.local/bin:/usr/local/bin:/usr/bin:/bin \
    T3CODE_HOME=/home/worker/.t3 \
    T3CODE_HOST=127.0.0.1 \
    T3CODE_PORT=3773 \
    T3CODE_TELEMETRY_ENABLED=false \
    DO_NOT_TRACK=1 \
    T3CODE_NO_BROWSER=1 \
    T3_WORKER_LIFECYCLE=persistent

USER 1000:1000
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

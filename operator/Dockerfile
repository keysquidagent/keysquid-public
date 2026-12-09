# keysquid-operator: syncs Keysquid secrets into Kubernetes Secrets.
#
#   docker build -f operator/Dockerfile -t ghcr.io/keysquid/operator:0.1.0 .     (context: repository root)
#
# Pin the base images by digest in CI (renovate/dependabot keep them current).
FROM node:22-bookworm-slim AS build
WORKDIR /src
# Only the bundler is needed; no install scripts run at build time.
# (esbuild's platform binary arrives as an optional dependency, so --ignore-scripts is fine.)
RUN npm install --no-save --ignore-scripts --no-audit --no-fund esbuild@0.28.2
COPY sdk/node/src ./sdk/node/src
COPY operator/src ./operator/src
COPY operator/build.mjs ./operator/build.mjs
RUN node operator/build.mjs

# Distroless, non-root (uid 65532): no shell, no package manager.
FROM gcr.io/distroless/nodejs22-debian12:nonroot
LABEL org.opencontainers.image.title="keysquid-operator" \
      org.opencontainers.image.description="Syncs Keysquid secrets into Kubernetes Secrets" \
      org.opencontainers.image.source="https://github.com/keysquid/keysquid" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build --chown=0:0 --chmod=0444 /src/operator/dist/keysquid-operator.mjs /app/keysquid-operator.mjs
USER 65532:65532
ENV NODE_ENV=production
EXPOSE 8081
CMD ["/app/keysquid-operator.mjs"]

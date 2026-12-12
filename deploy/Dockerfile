# Hardened ArchRig console container for government self hosting.
# Non root, no shell (distroless), production dependencies only. Run it with a read only root
# filesystem, all capabilities dropped and no new privileges (see docker-compose.yml).
# Build from the repository root: docker build -f deploy/Dockerfile -t archrig-console .

FROM node:22-bookworm-slim AS builder
WORKDIR /build
COPY package*.json ./
COPY packages/core/package*.json ./packages/core/
RUN npm ci --workspace=packages/core --include-workspace-root
COPY packages/core ./packages/core
RUN npm run build --workspace=packages/core

FROM node:22-bookworm-slim AS deps
WORKDIR /build
COPY package*.json ./
COPY packages/core/package*.json ./packages/core/
# Optional dependencies hold the local detection model runtime; leave them out of the console.
RUN npm ci --workspace=packages/core --omit=dev --omit=optional --ignore-scripts

FROM gcr.io/distroless/nodejs22-debian12:nonroot
WORKDIR /app
COPY --from=builder --chown=nonroot:nonroot /build/packages/core/dist /app/dist
COPY --from=builder --chown=nonroot:nonroot /build/packages/core/package.json /app/package.json
COPY --from=deps --chown=nonroot:nonroot /build/node_modules /app/node_modules
USER nonroot
EXPOSE 8040
ENV NODE_ENV=production ARCHRIG_DATA=/data HOST=0.0.0.0 PORT=8040
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "require('http').get('http://127.0.0.1:8040/healthz', (r) => process.exit(r.statusCode === 200 ? 0 : 1)).on('error', () => process.exit(1))"]
CMD ["/app/dist/cli/index.js", "server"]

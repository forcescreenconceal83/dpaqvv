# free signals: https://194-242-56-10.sslip.io/m/gh
# QuantumPatch web app: Next.js standalone server (built with docker-compose.yml at the repo root).
#
# In production, Caddy sends /api/* straight to the backend, so the rewrite in next.config.ts
# is not on the request path. QP_BACKEND_URL is still baked in here (rewrites are fixed at build
# time) so the image works if someone reaches it without Caddy.

FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
ARG QP_BACKEND_URL=http://app:8000
ARG NEXT_PUBLIC_SITE_URL=http://localhost
ENV QP_BACKEND_URL=$QP_BACKEND_URL \
    NEXT_PUBLIC_SITE_URL=$NEXT_PUBLIC_SITE_URL
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS run
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000
# Current system packages, and no package managers: the server only needs node itself
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules /opt/yarn-* /usr/local/bin/npm /usr/local/bin/npx \
              /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg
# The standalone server plus the static assets it serves (only what runs; no node_modules tree)
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
COPY --from=build --chown=node:node /app/public ./public
USER node
EXPOSE 3000
CMD ["node", "server.js"]

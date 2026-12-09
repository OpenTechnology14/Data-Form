# syntax=docker/dockerfile:1
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS build
WORKDIR /app
COPY package*.json tsconfig*.json ./
RUN npm ci --ignore-scripts
COPY src ./src
RUN npm run build && npm prune --omit=dev --ignore-scripts
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498
WORKDIR /app
ENV NODE_ENV=production DATA_FORM_CONFIG=/var/lib/data-form/config.json
COPY --from=build --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/dist ./dist
COPY --chown=node:node package.json LICENSE NOTICE ./
COPY --chown=node:node security ./security
COPY --chown=node:node scripts/container-smoke.mjs ./scripts/container-smoke.mjs
USER node
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=8s --start-period=10s --retries=3 CMD ["node", "/app/dist/health.js"]
ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["serve", "--config", "/var/lib/data-form/config.json"]

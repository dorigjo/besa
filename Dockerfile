# syntax=docker/dockerfile:1
FROM node:24.24.0-alpine3.24@sha256:0a86784c21bbebb1d901d01fcfb06659da580c0d7e81a712d93e4fa2fb3a89f0 AS build

WORKDIR /app

COPY package.json package-lock.json ./
RUN --mount=type=secret,id=norton_ca,required=false \
    if [ -r /run/secrets/norton_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/norton_ca; fi; \
    export NPM_CONFIG_STRICT_SSL=true; \
    npm ci --ignore-scripts

COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM node:24.24.0-alpine3.24@sha256:0a86784c21bbebb1d901d01fcfb06659da580c0d7e81a712d93e4fa2fb3a89f0 AS runtime

ENV NODE_ENV=production
WORKDIR /app

COPY package.json package-lock.json ./
RUN --mount=type=secret,id=norton_ca,required=false \
    if [ -r /run/secrets/norton_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/norton_ca; fi; \
    export NPM_CONFIG_STRICT_SSL=true; \
    npm ci --omit=dev --ignore-scripts && npm cache clean --force

COPY --from=build --chown=node:node /app/dist ./dist

USER node
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/health').then((response) => process.exit(response.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT ["node", "dist/index.js"]
CMD ["serve", "--host", "0.0.0.0"]

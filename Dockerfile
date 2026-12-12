# syntax=docker/dockerfile:1

FROM node:24.24.0-alpine3.25@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS build

WORKDIR /app

COPY package.json package-lock.json ./

RUN --mount=type=secret,id=norton_ca,required=false \
    set -eu; \
    if [ -r /run/secrets/norton_ca ]; then \
        export NODE_EXTRA_CA_CERTS=/run/secrets/norton_ca; \
    fi; \
    export NPM_CONFIG_STRICT_SSL=true; \
    npm ci --ignore-scripts

COPY tsconfig.json ./
COPY src ./src

RUN npm run build

FROM node:24.24.0-alpine3.25@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS production-deps

WORKDIR /app

COPY package.json package-lock.json ./

RUN --mount=type=secret,id=norton_ca,required=false \
    set -eu; \
    if [ -r /run/secrets/norton_ca ]; then \
        export NODE_EXTRA_CA_CERTS=/run/secrets/norton_ca; \
    fi; \
    export NPM_CONFIG_STRICT_SSL=true; \
    npm ci --omit=dev --ignore-scripts

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS runtime

LABEL org.opencontainers.image.source="https://github.com/dorigjo/besa"

RUN --mount=type=secret,id=norton_ca,required=false \
    set -eu; \
    if [ -r /run/secrets/norton_ca ]; then \
        cat /etc/ssl/certs/ca-certificates.crt \
            /run/secrets/norton_ca > /tmp/build-ca.pem; \
        export SSL_CERT_FILE=/tmp/build-ca.pem; \
        trap 'rm -f /tmp/build-ca.pem' EXIT; \
    fi; \
    apk upgrade --no-cache; \
    apk add --no-cache ca-certificates libstdc++ libgcc; \
    addgroup -g 1000 node; \
    adduser -D -u 1000 -G node node

ENV NODE_ENV=production

WORKDIR /app

COPY --from=build /usr/local/bin/node /usr/local/bin/node
COPY --from=build /app/dist ./dist
COPY --from=production-deps /app/node_modules ./node_modules
COPY package.json package-lock.json ./

RUN node --version

USER node

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["node", "dist/index.js"]
CMD ["serve", "--host", "0.0.0.0"]

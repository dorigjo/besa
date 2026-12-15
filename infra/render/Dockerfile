FROM node:24.22.3-alpine3.24@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY src ./src
RUN npm run build
COPY examples/commercial-verifier/package.json examples/commercial-verifier/package-lock.json ./examples/commercial-verifier/
RUN npm ci --ignore-scripts --omit=dev --prefix examples/commercial-verifier
# Run the reviewed local SDK, not the older registry package used by the example.
RUN rm -rf examples/commercial-verifier/node_modules/@dorigjo/besa/dist
RUN cp -R dist examples/commercial-verifier/node_modules/@dorigjo/besa/dist
RUN cp package.json examples/commercial-verifier/node_modules/@dorigjo/besa/package.json

FROM node:24.22.3-alpine3.24@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5
RUN apk add --no-cache python3 openssl
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build --chown=node:node /app/dist ./dist
COPY --from=build --chown=node:node /app/examples/commercial-verifier/node_modules ./examples/commercial-verifier/node_modules
COPY --chown=node:node examples/commercial-verifier/package.json examples/commercial-verifier/schema.sql ./examples/commercial-verifier/
COPY --chown=node:node examples/commercial-verifier/src ./examples/commercial-verifier/src
COPY --chown=node:node conformance/verify_receiver_audit.py conformance/canonical_v1.py conformance/check_pre_execution_v1.py ./conformance/
COPY --chown=node:node infra/render ./infra/render
USER node
EXPOSE 8788
CMD ["node", "examples/commercial-verifier/src/server.mjs"]

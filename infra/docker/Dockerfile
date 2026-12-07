# syntax=docker/dockerfile:1
FROM node:26-alpine AS build
ENV PNPM_HOME=/pnpm
ENV PATH="$PNPM_HOME:$PATH"
RUN npm install -g corepack && corepack enable
WORKDIR /repo
COPY pnpm-workspace.yaml pnpm-lock.yaml package.json turbo.json tsconfig.base.json .npmrc ./
COPY apps/api/ apps/api/
COPY packages/ packages/
COPY sdks/web/ sdks/web/
COPY openapi/ openapi/
RUN pnpm install --frozen-lockfile
RUN pnpm build
RUN pnpm --filter=@komisar/api deploy --prod /prod/api

FROM node:26-alpine AS runtime
ENV NODE_ENV=production
WORKDIR /app
RUN addgroup -g 10001 -S komisar \
  && adduser -u 10001 -S komisar -G komisar \
  && mkdir -p /data \
  && chown -R 10001:10001 /data
COPY --from=build --chown=10001:10001 /prod/api /app/api
# The schema reconciler loads its PostgreSQL catalog queries through
# import.meta.url-relative paths, which break once bundled into
# dist/index.mjs; the bundle looks for them at /app/api/sql/postgresql.
COPY --from=build --chown=10001:10001 /prod/api/node_modules/.pnpm/@epicquest-studios+schema-reconciler-postgresql@*/node_modules/@epicquest-studios/schema-reconciler-postgresql/dist/sql /app/api/sql
COPY --from=build --chown=10001:10001 /repo/openapi/openapi.yaml /app/openapi/openapi.yaml
COPY --from=build --chown=10001:10001 /repo/sdks/web/dist/komisar.mjs /app/elements.js
USER 10001:10001
ENV PORT=3000 \
    DATABASE_URL=/data/komisar.db \
    KOMISAR_ELEMENTS_PATH=/app/elements.js \
    KOMISAR_OPENAPI_PATH=/app/openapi/openapi.yaml
EXPOSE 3000
VOLUME ["/data"]
CMD ["node", "/app/api/dist/index.mjs"]

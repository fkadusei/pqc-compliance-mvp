# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
FROM --platform=$BUILDPLATFORM node:24.19.0-bookworm-slim@sha256:a9f5f7c91a432850b2a8a7797adf5eadb6c733ceed61167806cee7ea7fbc29df AS frontend
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/tsconfig.json ./
COPY web/apps ./apps
COPY web/packages ./packages
RUN --mount=type=cache,target=/root/.npm,sharing=locked \
    npm ci --ignore-scripts --no-audit --no-fund \
    && npm run build \
    && node -e 'const p=require("./package.json"); process.stdout.write(p.version+"\n")' > /out-frontend-version

FROM --platform=$BUILDPLATFORM golang:1.26.6-bookworm@sha256:116d58cbd88c1297624acc6e967a060012422bacf9930927e23fb719189c6f36 AS backend
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked go mod download
COPY cmd/pqcscan-web ./cmd/pqcscan-web
COPY internal ./internal
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -buildvcs=false -trimpath -ldflags="-s -w" -o /out/pqcscan-web ./cmd/pqcscan-web

FROM alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 65532 pqcscan \
    && adduser -S -D -H -u 65532 -G pqcscan pqcscan \
    && install -d -o 65532 -g 65532 -m 0755 /opt/pqcscan/web /opt/pqcscan/release
COPY --from=backend --chown=65532:65532 /out/pqcscan-web /usr/local/bin/pqcscan-web
COPY --from=frontend --chown=65532:65532 /src/web/dist/dashboard /opt/pqcscan/web
COPY --from=frontend --chown=65532:65532 /out-frontend-version /opt/pqcscan/release/frontend-version
RUN set -eu; \
    backend_version="$(/usr/local/bin/pqcscan-web version)"; \
    frontend_version="$(cat /opt/pqcscan/release/frontend-version)"; \
    test "$backend_version" = "$frontend_version"; \
    printf '{"schema_version":"1.0.0","backend_version":"%s","frontend_version":"%s","static_root":"/opt/pqcscan/web"}\n' \
      "$backend_version" "$frontend_version" > /opt/pqcscan/release/matched-web.json; \
    chown 65532:65532 /opt/pqcscan/release/matched-web.json; \
    chmod 0444 /opt/pqcscan/release/frontend-version /opt/pqcscan/release/matched-web.json
USER 65532:65532
EXPOSE 8443 9443
ENTRYPOINT ["/usr/local/bin/pqcscan-web"]
CMD ["version"]

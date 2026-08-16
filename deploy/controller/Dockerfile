# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
FROM --platform=$BUILDPLATFORM golang:1.25-bookworm@sha256:e401dae1bf814e29204a8cb7915682e1780951e609ca0dd8865ee1937f510c48 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked go mod download
COPY cmd/pqcscan-controller ./cmd/pqcscan-controller
COPY internal ./internal
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -buildvcs=false -trimpath -ldflags="-s -w" -o /out/pqcscan-controller ./cmd/pqcscan-controller

FROM alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 65532 pqcscan \
    && adduser -S -D -H -u 65532 -G pqcscan pqcscan
COPY --from=build --chown=65532:65532 /out/pqcscan-controller /usr/local/bin/pqcscan-controller
USER 65532:65532
EXPOSE 9091
ENTRYPOINT ["/usr/local/bin/pqcscan-controller"]
CMD ["run", "--config", "/etc/pqcscan/controller.json"]

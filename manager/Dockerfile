# Build with manager/ as the entire context. No vendor payload or UI build.
FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
COPY migrations/ migrations/
ARG TARGETOS
ARG TARGETARCH
ARG SOURCE_URL=https://github.com/MTG-Thomas/beacon
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
    -mod=readonly -trimpath -ldflags="-s -w -X github.com/MTG-Thomas/beacon/manager/internal/web.sourceURL=${SOURCE_URL}" -o /beacon ./cmd/beacon

FROM scratch
ARG SOURCE_URL=https://github.com/MTG-Thomas/beacon
LABEL org.opencontainers.image.source=${SOURCE_URL} org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /beacon /beacon
USER 65532:65532
ENTRYPOINT ["/beacon"]

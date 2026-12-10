# Krino's image: one static binary on a distroless base, running as a
# non-root user. Build with:
#
#   podman build -t ghcr.io/radmike78/krino:dev -f Containerfile .
#
# The base images are pinned by tag here; pin them by digest for a release.
FROM docker.io/library/golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/krino ./cmd/krino

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/krino /usr/local/bin/krino
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/krino"]

# syntax=docker/dockerfile:1
# open-approval: the service and the MCP Gate, one static binary on distroless.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/open-approval ./cmd/open-approval

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/open-approval /usr/local/bin/open-approval
USER nonroot:nonroot
# 8080 inbox, 8081 Integration API, 8090 MCP Gate, 9090 metrics
EXPOSE 8080 8081 8090 9090
ENTRYPOINT ["/usr/local/bin/open-approval"]
CMD ["serve"]

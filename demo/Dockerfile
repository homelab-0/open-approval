# syntax=docker/dockerfile:1
# The Compose demo's own tools: the seed, the fake CRM and the demo agent.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/demo ./demo \
 && mkdir /out/state

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/demo /usr/local/bin/demo
# An empty volume mounted here starts out owned by nonroot, so the seed can write it.
COPY --from=build --chown=nonroot:nonroot /out/state /state
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/demo"]

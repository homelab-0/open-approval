<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-dark.svg">
    <img src="docs/brand/lockup-light.svg" alt="open-approval" width="360">
  </picture>
</p>

# open-approval

the AI approval system you have been looking for

## Try it

```sh
docker compose -f demo/compose.yaml up --build
```

This runs the whole loop on your laptop: an agent calls a fake CRM through the MCP Gate, and you approve or deny the call in the inbox. [demo/README.md](demo/README.md) walks through the three scenes.

## Development

You need Go (see `go.mod`) and Docker: the tests start Postgres in a container and fail, rather than skip, without it.

```sh
go test -race ./...                 # unit and in-process acceptance tests
go test -tags e2e -count=1 ./e2e/   # the end-to-end suite, on the Compose demo
go generate ./...                   # regenerate API types (oapi-codegen) and queries (sqlc)
go run ./cmd/open-approval token generate
```

The end-to-end suite builds and runs the Compose demo, so it can't run while the demo, or another run of the suite, does on the same Docker. `-count=1` keeps Go from reporting a cached pass without starting the stack. [docs/acceptance.md](docs/acceptance.md) maps each item of the MVP acceptance brief to the tests that prove it.

The Integration API's contract is [`api/openapi.yaml`](api/openapi.yaml).

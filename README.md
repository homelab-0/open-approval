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
go test -race ./...     # unit and in-process acceptance tests
go generate ./...       # regenerate API types (oapi-codegen) and queries (sqlc)
go run ./cmd/open-approval token generate
```

The Integration API's contract is [`api/openapi.yaml`](api/openapi.yaml).

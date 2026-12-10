// Package store owns open-approval's Postgres schema: embedded goose
// migrations, run under an advisory lock, and the sqlc-generated queries in
// the db subpackage.
package store

//go:generate go tool sqlc generate -f ../../sqlc.yaml

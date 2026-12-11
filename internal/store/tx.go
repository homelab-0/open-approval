package store

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type txKey struct{}

// WithTx returns a context carrying tx. Work started with BeginFunc under
// that context joins tx (as a savepoint) instead of opening its own
// transaction, so it commits or rolls back together with tx.
func WithTx(ctx context.Context, tx pgx.Tx) context.Context {
	return context.WithValue(ctx, txKey{}, tx)
}

// WithoutTx returns ctx without the transaction WithTx put in it, so work
// done with it commits on its own.
func WithoutTx(ctx context.Context) context.Context {
	return context.WithValue(ctx, txKey{}, nil)
}

// BeginFunc runs fn in a transaction: a savepoint of the context's
// transaction if it carries one, otherwise a new transaction from pool.
func BeginFunc(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) error {
	if tx, ok := ctx.Value(txKey{}).(pgx.Tx); ok {
		return pgx.BeginFunc(ctx, tx, fn)
	}
	return pgx.BeginFunc(ctx, pool, fn)
}

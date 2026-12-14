// Package leader elects one replica to do a job, such as holding a
// Channel's connection, with a Postgres session advisory lock. The lock is
// held on a connection of its own, outside the pool, for as long as the job
// runs; if that connection is lost, Postgres frees the lock, the job is
// stopped, and any replica may take over.
package leader

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Run runs job while this replica holds the lock named name, trying to take
// it every retry, and checking it still holds it as often, until ctx ends.
// A replica waiting its turn keeps one connection for its tries.
func Run(ctx context.Context, pool *pgxpool.Pool, name string, retry time.Duration, log *slog.Logger, job func(context.Context)) {
	var conn *pgx.Conn
	drop := func() {
		if conn != nil {
			_ = conn.Close(context.WithoutCancel(ctx)) // closing frees the lock either way
			conn = nil
		}
	}
	defer drop()
	for ctx.Err() == nil {
		var held bool
		var err error
		if conn == nil {
			conn, err = pgx.ConnectConfig(ctx, pool.Config().ConnConfig.Copy())
		}
		if err == nil {
			held, err = lead(ctx, conn, name, retry, job)
		}
		if err != nil && ctx.Err() == nil {
			log.Warn("leader election failed", "lock", name, "error", err.Error())
		}
		if held || err != nil {
			drop() // the lock goes with the connection
		}
		if held {
			continue // try again at once: the job stopped, perhaps on its own
		}
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
	}
}

// lead takes the lock on conn if it is free and, if it does, runs job until
// ctx ends, the job returns or conn fails. held says whether it took the
// lock, which conn then holds until it is closed.
func lead(ctx context.Context, conn *pgx.Conn, name string, check time.Duration, job func(context.Context)) (held bool, err error) {
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock(hashtextextended($1, 0))", name).Scan(&held); err != nil || !held {
		return false, err
	}
	jobCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		job(jobCtx)
	}()
	tick := time.NewTicker(check)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return true, nil
		case <-ctx.Done():
			stop()
			<-done
			return true, nil
		case <-tick.C:
			if err := conn.Ping(ctx); err != nil && ctx.Err() == nil {
				stop()
				<-done
				return true, err
			}
		}
	}
}

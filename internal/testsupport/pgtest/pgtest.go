// Package pgtest gives each test its own Postgres database, cloned from a
// migrated template in one container per test package.
//
// The service connects as an ordinary role that owns its database, as in a
// real deployment; SuperuserURL gives tests the powers of a database admin,
// for example to tamper with the audit trail.
//
// Tests fail, never skip, when Docker is unavailable: acceptance coverage
// must not disappear silently.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/homelab-0/open-approval/internal/store"
)

const (
	image       = "postgres:17-alpine"
	template    = "oa_template"
	serviceRole = "oa_service"
)

var (
	once            sync.Once
	baseURL         *url.URL // the superuser
	servicePassword = randomPassword()
	initErr         error
	counter         atomic.Int64
)

// NewDatabase returns the URL of a fresh, fully migrated database that is
// dropped when the test ends.
func NewDatabase(t testing.TB) string {
	t.Helper()
	once.Do(func() { initErr = start() })
	if initErr != nil {
		t.Fatalf("pgtest: Postgres is unavailable (is Docker running?): %v", initErr)
	}
	ctx := context.Background()
	name := fmt.Sprintf("oa_test_%d", counter.Add(1))
	admin := connect(t, ctx, "postgres")
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s OWNER %s", name, template, serviceRole)); err != nil {
		t.Fatalf("pgtest: create database: %v", err)
	}
	t.Cleanup(func() {
		admin := connect(t, ctx, "postgres")
		defer admin.Close(ctx)
		_, _ = admin.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", name))
	})
	return serviceURL(name)
}

// NewEmptyDatabase returns the URL of a fresh database with no migrations
// applied, for tests of migration itself.
func NewEmptyDatabase(t testing.TB) string {
	t.Helper()
	once.Do(func() { initErr = start() })
	if initErr != nil {
		t.Fatalf("pgtest: Postgres is unavailable (is Docker running?): %v", initErr)
	}
	ctx := context.Background()
	name := fmt.Sprintf("oa_empty_%d", counter.Add(1))
	admin := connect(t, ctx, "postgres")
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s OWNER %s", name, serviceRole)); err != nil {
		t.Fatalf("pgtest: create database: %v", err)
	}
	t.Cleanup(func() {
		admin := connect(t, ctx, "postgres")
		defer admin.Close(ctx)
		_, _ = admin.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", name))
	})
	return serviceURL(name)
}

// SuperuserURL returns a URL for the same database as databaseURL, connecting
// as the superuser.
func SuperuserURL(t testing.TB, databaseURL string) string {
	t.Helper()
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	return withDatabase(u.Path[1:])
}

func start() error {
	ctx := context.Background()
	c, err := postgres.Run(ctx, image,
		postgres.WithDatabase("postgres"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword(randomPassword()),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).WithStartupTimeout(60*time.Second)),
	)
	if err != nil {
		return err
	}
	dsn, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return err
	}
	if baseURL, err = url.Parse(dsn); err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, withDatabase("postgres"))
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	for _, stmt := range []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", serviceRole, servicePassword),
		fmt.Sprintf("CREATE DATABASE %s OWNER %s", template, serviceRole),
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	// The template must have no open connections when it is cloned, and
	// Migrate closes its own.
	return store.Migrate(ctx, serviceURL(template))
}

// randomPassword returns a fresh password for the throwaway container.
func randomPassword() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func connect(t testing.TB, ctx context.Context, db string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(ctx, withDatabase(db))
	if err != nil {
		t.Fatalf("pgtest: connect: %v", err)
	}
	return conn
}

func serviceURL(name string) string {
	u, _ := url.Parse(withDatabase(name))
	u.User = url.UserPassword(serviceRole, servicePassword)
	return u.String()
}

func withDatabase(name string) string {
	u := *baseURL
	u.Path = "/" + name
	return u.String()
}

// Package pgtest gives each test its own Postgres database, cloned from a
// migrated template in one container per test package.
//
// As in a hardened deployment, an ordinary owner role owns each database and
// runs migrations (OwnerURL), and the service connects as a second role that
// holds only the privileges migrations grant it. SuperuserURL gives tests the
// powers of a database admin, for example to tamper with the audit trail.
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
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/homelab-0/open-approval/internal/store"
)

// ServiceRole is the database role the service connects as.
const ServiceRole = "oa_service"

// ContractPool models a compatible writer in an isolated database. It
// cannot enroll a Runtime or activate the database minimum.
func ContractPool(t testing.TB, url string) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"api_version": "2", "delegations": "1", "interactive": "1",
		"shared": "1", "authorization_contract": "2",
	} {
		cfg.ConnConfig.RuntimeParams["open_approval."+key] = value
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

const (
	image       = "postgres:17-alpine"
	template    = "oa_template"
	ownerRole   = "oa_owner"
	serviceRole = ServiceRole
)

var (
	once      sync.Once
	baseURL   *url.URL // the superuser
	passwords = map[string]string{ownerRole: randomPassword(), serviceRole: randomPassword()}
	initErr   error
	counter   atomic.Int64
)

// NewDatabase returns the service's URL for a fresh, fully migrated database
// that is dropped when the test ends.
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
	if _, err := admin.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s OWNER %s", name, template, ownerRole)); err != nil {
		t.Fatalf("pgtest: create database: %v", err)
	}
	t.Cleanup(func() {
		admin := connect(t, ctx, "postgres")
		defer admin.Close(ctx)
		_, _ = admin.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", name))
	})
	return roleURL(serviceRole, name)
}

// NewEmptyDatabase returns the owner's URL for a fresh database with no
// migrations applied, for tests of migration itself. A service given only
// that URL runs as the owner, the single-role setup.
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
	if _, err := admin.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s OWNER %s", name, ownerRole)); err != nil {
		t.Fatalf("pgtest: create database: %v", err)
	}
	t.Cleanup(func() {
		admin := connect(t, ctx, "postgres")
		defer admin.Close(ctx)
		_, _ = admin.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", name))
	})
	return roleURL(ownerRole, name)
}

// OwnerURL returns a URL for the same database as databaseURL, connecting as
// the role that owns it.
func OwnerURL(t testing.TB, databaseURL string) string {
	t.Helper()
	return roleURL(ownerRole, databaseName(t, databaseURL))
}

// SuperuserURL returns a URL for the same database as databaseURL, connecting
// as the superuser.
func SuperuserURL(t testing.TB, databaseURL string) string {
	t.Helper()
	return withDatabase(databaseName(t, databaseURL))
}

func databaseName(t testing.TB, databaseURL string) string {
	t.Helper()
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Path[1:]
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
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", ownerRole, passwords[ownerRole]),
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", serviceRole, passwords[serviceRole]),
		fmt.Sprintf("CREATE DATABASE %s OWNER %s", template, ownerRole),
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	// The template must have no open connections when it is cloned, and
	// Migrate closes its own.
	return store.Migrate(ctx, roleURL(ownerRole, template), roleURL(serviceRole, template))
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

func roleURL(role, db string) string {
	u, _ := url.Parse(withDatabase(db))
	u.User = url.UserPassword(role, passwords[role])
	return u.String()
}

func withDatabase(name string) string {
	u := *baseURL
	u.Path = "/" + name
	return u.String()
}

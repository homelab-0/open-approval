package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/config"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

const usage = `Usage: open-approval <command>

Commands:
  serve            Run the service (inbox, Integration API and metrics listeners).
  migrate          Apply pending database migrations, then exit.
  token generate   Print a new Integration token and the SHA-256 hash to put in Policy.
  audit verify     Check every Tenant's audit hash chain; exit 1 at the first broken link.

Configuration is read from OA_* environment variables.
`

// Run runs one command and returns the process exit code. serve runs until
// ctx is cancelled.
func Run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 1 && args[0] == "serve":
		return serve(ctx, getenv, stderr)
	case len(args) == 1 && args[0] == "migrate":
		return migrate(ctx, getenv, stderr)
	case len(args) == 2 && args[0] == "token" && args[1] == "generate":
		return generateToken(stdout, stderr)
	case len(args) == 2 && args[0] == "audit" && args[1] == "verify":
		return verifyAudit(ctx, getenv, stdout, stderr)
	case len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help"):
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
}

func serve(ctx context.Context, getenv func(string) string, stderr io.Writer) int {
	srv, err := Start(ctx, Options{Getenv: getenv, Logs: stderr})
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: %v\n", err)
		return 1
	}
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(stderr, "open-approval: shutdown: %v\n", err)
		return 1
	}
	return 0
}

func migrate(ctx context.Context, getenv func(string) string, stderr io.Writer) int {
	url, err := config.LoadDatabaseURL(getenv)
	if err == nil {
		err = store.Migrate(ctx, url)
	}
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: %v\n", err)
		return 1
	}
	return 0
}

// verifyAudit checks the audit trail in one read-only snapshot, so appends
// made while it runs neither break nor extend what it checks.
func verifyAudit(ctx context.Context, getenv func(string) string, stdout, stderr io.Writer) int {
	url, err := config.LoadDatabaseURL(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: %v\n", err)
		return 1
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: %v\n", err)
		return 1
	}
	defer conn.Close(context.Background()) //nolint:errcheck // read-only; nothing to lose
	var rep audit.Report
	err = pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rep, err = audit.Verify(ctx, db.New(tx))
		return err
	})
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: audit verify: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "ok: %d events in %d tenants\n", rep.Events, rep.Tenants)
	return 0
}

// TokenPrefix marks open-approval Integration tokens, so secret scanners can
// recognize them.
const TokenPrefix = "oai_"

func generateToken(stdout, stderr io.Writer) int {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		fmt.Fprintf(stderr, "open-approval: %v\n", err)
		return 1
	}
	token := TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	if _, err := fmt.Fprintf(stdout, "token:  %s\nsha256: %s\n", token, hex.EncodeToString(sum[:])); err != nil {
		fmt.Fprintf(stderr, "open-approval: writing the token failed: %v\n", err)
		return 1
	}
	fmt.Fprintln(stderr, "Store the token in the Integration's secret store and put the sha256 hash in Policy. It is not shown again.")
	return 0
}

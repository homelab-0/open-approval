package app

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/config"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
	"github.com/homelab-0/open-approval/internal/token"
)

const usage = `Usage: open-approval <command>

Commands:
  serve            Run the service (inbox, Integration API and metrics listeners).
  gate             Run the MCP Gate in front of the MCP servers named in OA_GATE_CONFIG.
  migrate          Apply pending database migrations, then exit.
  identity adopt TENANT POLICY_SHA256
  identity status TENANT HANDLE
  identity suspend   Read a verified recovery intent from stdin.
  identity apply     Resume the same intent against deployed Policy.
  runtime adopt TENANT POLICY_SHA256
  runtime status TENANT INTEGRATION RUNTIME
  runtime activate TENANT INTEGRATION RUNTIME REVISION
                   Permanently require compatible writers and enroll this Runtime.
  runtime disable TENANT INTEGRATION RUNTIME
  runtime resume TENANT INTEGRATION RUNTIME REVISION
  runtime revoke TENANT INTEGRATION RUNTIME CREDENTIAL_ID
  runtime credential-id
                   Read a Gate token SHA-256 from stdin and print its ID.
  token generate   Print a new Integration token and the SHA-256 hash to put in Policy.
  audit verify [--anchors FILE]
                   Check every Tenant's audit hash chain; exit 1 at the first broken link.
                   With --anchors, also check it against the chain heads anchored in the
                   service log FILE ("-" for stdin), which shows deleted newest events.

Configuration is read from OA_* environment variables.
`

// Run runs one command and returns the process exit code. serve and gate run
// until ctx is cancelled.
func Run(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	switch {
	case len(args) > 0 && (args[0] == "runtime" || args[0] == "identity"):
		if err := operate(ctx, args, getenv, stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "open-approval %s: %v\n", args[0], err)
			return 1
		}
		return 0
	case len(args) == 1 && args[0] == "serve":
		return serve(ctx, getenv, stdout, stderr)
	case len(args) == 1 && args[0] == "gate":
		return runGate(ctx, getenv, stderr)
	case len(args) == 1 && args[0] == "migrate":
		return migrate(ctx, getenv, stderr)
	case len(args) == 2 && args[0] == "token" && args[1] == "generate":
		return generateToken(stdout, stderr)
	case len(args) == 2 && args[0] == "audit" && args[1] == "verify":
		return verifyAudit(ctx, getenv, nil, stdout, stderr)
	case len(args) == 4 && args[0] == "audit" && args[1] == "verify" && args[2] == "--anchors":
		anchors, err := readAnchors(args[3], stdin)
		if err != nil {
			fmt.Fprintf(stderr, "open-approval: audit verify: %v\n", err)
			return 1
		}
		return verifyAudit(ctx, getenv, anchors, stdout, stderr)
	case len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help"):
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
}

func serve(ctx context.Context, getenv func(string) string, stdout, stderr io.Writer) int {
	srv, err := Start(ctx, Options{Getenv: getenv, Logs: stderr, Stdout: stdout})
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
	d, err := config.LoadDatabase(getenv)
	if err == nil {
		err = store.Migrate(ctx, d.MigrationURL(), d.URL)
	}
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: %v\n", err)
		return 1
	}
	return 0
}

// readAnchors reads the anchors from a service log file, or stdin for "-".
// readAnchors reads the anchors from the service log at path, or stdin for
// "-". A log with none is refused: asking to check against anchors and
// checking against none would pass what the anchors exist to catch.
func readAnchors(path string, stdin io.Reader) ([]audit.Anchor, error) {
	r := stdin
	if path != "-" {
		f, err := os.Open(path) //nolint:gosec // the operator names the log to read
		if err != nil {
			return nil, err
		}
		defer f.Close() //nolint:errcheck // read only
		r = f
	}
	anchors, err := audit.ReadAnchors(r)
	if err == nil && len(anchors) == 0 {
		err = fmt.Errorf("no audit anchor lines in %s", path)
	}
	return anchors, err
}

// verifyAudit checks the audit trail in one read-only snapshot, so appends
// made while it runs neither break nor extend what it checks.
func verifyAudit(ctx context.Context, getenv func(string) string, anchors []audit.Anchor, stdout, stderr io.Writer) int {
	d, err := config.LoadDatabase(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: %v\n", err)
		return 1
	}
	conn, err := pgx.Connect(ctx, d.URL)
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: %v\n", err)
		return 1
	}
	defer conn.Close(context.Background())
	var rep audit.Report
	err = pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rep, err = audit.Verify(ctx, db.New(tx), anchors)
		return err
	})
	if err != nil {
		fmt.Fprintf(stderr, "open-approval: audit verify: %v\n", err)
		return 1
	}
	if anchors != nil {
		fmt.Fprintf(stdout, "ok: %d events in %d tenants, %d anchors\n", rep.Events, rep.Tenants, rep.Anchors)
		return 0
	}
	fmt.Fprintf(stdout, "ok: %d events in %d tenants\n", rep.Events, rep.Tenants)
	return 0
}

func generateToken(stdout, stderr io.Writer) int {
	t := token.New(token.IntegrationPrefix)
	if _, err := fmt.Fprintf(stdout, "token:  %s\nsha256: %s\n", t, token.SHA256(t)); err != nil {
		fmt.Fprintf(stderr, "open-approval: writing the token failed: %v\n", err)
		return 1
	}
	fmt.Fprintln(stderr, "Store the token in the Integration's secret store and put the sha256 hash in Policy. It is not shown again.")
	return 0
}

func operate(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 2 && args[0] == "runtime" && args[1] == "credential-id" {
		raw, err := io.ReadAll(io.LimitReader(stdin, 128))
		if err != nil {
			return err
		}
		h := strings.ToLower(strings.TrimSpace(string(raw)))
		if _, err := hex.DecodeString(h); err != nil || len(h) != 64 {
			return fmt.Errorf("expected one SHA-256 hash")
		}
		_, err = fmt.Fprintln(stdout, token.CredentialID(h))
		return err
	}
	d, err := config.LoadDatabase(getenv)
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, d.MigrationURL())
	if err != nil {
		return fmt.Errorf("database connection failed")
	}
	defer conn.Close(ctx)
	if args[0] == "identity" {
		return policy.OperateIdentity(ctx, conn, args[1:], getenv("OA_POLICY_DIR"), getenv("OA_OIDC_ISSUER"), stdin, stdout)
	}
	if len(args) == 5 && args[1] == "status" {
		return policy.RuntimeStatus(ctx, conn, args[2], args[3], args[4], stdout)
	}
	return policy.OperateRuntime(ctx, conn, args[1:])
}

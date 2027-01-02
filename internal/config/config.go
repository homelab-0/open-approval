// Package config reads open-approval's deployment configuration from OA_*
// environment variables. Secrets also accept OA_<NAME>_FILE, naming a file
// that holds the value. The service has no config file; the MCP Gate reads
// one, naming the servers it fronts (OA_GATE_CONFIG).
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the deployment configuration.
type Config struct {
	Workload             *Workload
	Database             Database
	PublicURL            *url.URL
	InsecureDev          bool
	PolicyDir            string
	InboxAddr            string
	APIAddr              string
	MetricsAddr          string
	AutoMigrate          bool
	PolicyDispatch       bool
	MaxPendingPerRuntime int
	// ClaimWindow is how long an Integration has to report an authorized
	// write's Outcome before it becomes unknown.
	ClaimWindow time.Duration
	// PolicyReloadInterval is how often the Policy directory is checked for
	// changes.
	PolicyReloadInterval time.Duration
	// SweepInterval is how often pending requests and Grants past their
	// expiry are marked expired.
	SweepInterval time.Duration
	LogLevel      slog.Level
	OIDC          OIDC
	Sessions      Sessions
	Audit         Audit
	Discord       Discord
}

// Discord configures the Discord Channel. With no keys it is off.
type Discord struct {
	// ClientID and ClientSecret are the Discord application's OAuth2
	// client, for linking.
	ClientID     string
	ClientSecret string
	// BotToken is the application's bot, which sends the messages.
	BotToken string
	// RequireMFA refuses to link a Discord account without multi-factor
	// authentication.
	RequireMFA bool
}

// Enabled says whether the Discord Channel is on: its keys are set.
func (d Discord) Enabled() bool { return d.ClientID != "" }

// Audit configures the Audit Trail's copies, Anchors and retention.
type Audit struct {
	// Stdout copies each event to stdout as a JSON line tagged "audit": true.
	Stdout bool
	// AnchorInterval is how often each Tenant's chain head is logged.
	AnchorInterval time.Duration
	// Retention is how long events are kept; never under MinRetention.
	Retention time.Duration
	// RetentionInterval is how often old events and rows are pruned.
	RetentionInterval time.Duration
}

// OIDC is the deployment's one OpenID Connect issuer and its client.
type OIDC struct {
	Issuer       string
	ClientID     string
	ClientSecret string
}

// Sessions bounds how long an inbox session lasts.
type Sessions struct {
	// IdleTimeout ends a session not used for this long.
	IdleTimeout time.Duration
	// AbsoluteTimeout ends a session this long after sign-in, however busy.
	AbsoluteTimeout time.Duration
}

// Defaults for settings that have one.
const (
	DefaultPolicyDir            = "/etc/open-approval/policy"
	DefaultInboxAddr            = ":8080"
	DefaultAPIAddr              = ":8081"
	DefaultMetricsAddr          = ":9090"
	DefaultMaxPendingPerRuntime = 20
	DefaultClaimWindow          = 5 * time.Minute
	DefaultPolicyReloadInterval = 10 * time.Second
	DefaultSweepInterval        = 30 * time.Second
	DefaultSessionIdle          = 8 * time.Hour
	DefaultSessionAbsolute      = 24 * time.Hour
	DefaultAnchorInterval       = time.Hour
	DefaultRetention            = 400 * Day
	MinRetention                = 30 * Day
	DefaultRetentionInterval    = 24 * time.Hour
)

// Day is 24 hours, the unit OA_AUDIT_RETENTION is usually given in.
const Day = 24 * time.Hour

// Load reads the configuration through getenv. Every problem is reported at
// once.
func Load(getenv func(string) string) (Config, error) {
	r := reader{getenv: getenv}
	c := Config{
		Workload:             r.workload(false),
		Database:             r.database(),
		InsecureDev:          r.boolean("OA_INSECURE_DEV", false),
		PolicyDir:            r.str("OA_POLICY_DIR", DefaultPolicyDir),
		InboxAddr:            r.str("OA_INBOX_ADDR", DefaultInboxAddr),
		APIAddr:              r.str("OA_API_ADDR", DefaultAPIAddr),
		MetricsAddr:          r.str("OA_METRICS_ADDR", DefaultMetricsAddr),
		AutoMigrate:          r.boolean("OA_AUTO_MIGRATE", true),
		PolicyDispatch:       r.boolean("OA_POLICY_DISPATCH", false),
		MaxPendingPerRuntime: r.positiveInt("OA_MAX_PENDING_PER_RUNTIME", DefaultMaxPendingPerRuntime),
		ClaimWindow:          r.duration("OA_CLAIM_WINDOW", DefaultClaimWindow),
		PolicyReloadInterval: r.duration("OA_POLICY_RELOAD_INTERVAL", DefaultPolicyReloadInterval),
		SweepInterval:        r.duration("OA_SWEEP_INTERVAL", DefaultSweepInterval),
		LogLevel:             r.level("OA_LOG_LEVEL"),
		OIDC: OIDC{
			Issuer:       r.str("OA_OIDC_ISSUER", ""),
			ClientID:     r.str("OA_OIDC_CLIENT_ID", ""),
			ClientSecret: r.secret("OA_OIDC_CLIENT_SECRET", true),
		},
		Sessions: Sessions{
			IdleTimeout:     r.duration("OA_SESSION_IDLE_TIMEOUT", DefaultSessionIdle),
			AbsoluteTimeout: r.duration("OA_SESSION_ABSOLUTE_TIMEOUT", DefaultSessionAbsolute),
		},
		Discord: Discord{
			ClientID:     r.str("OA_DISCORD_CLIENT_ID", ""),
			ClientSecret: r.secret("OA_DISCORD_CLIENT_SECRET", false),
			BotToken:     r.secret("OA_DISCORD_BOT_TOKEN", false),
			RequireMFA:   r.boolean("OA_DISCORD_REQUIRE_MFA", true),
		},
		Audit: Audit{
			Stdout:            r.boolean("OA_AUDIT_STDOUT", false),
			AnchorInterval:    r.duration("OA_AUDIT_ANCHOR_INTERVAL", DefaultAnchorInterval),
			Retention:         r.retention("OA_AUDIT_RETENTION"),
			RetentionInterval: r.duration("OA_RETENTION_INTERVAL", DefaultRetentionInterval),
		},
	}
	if c.OIDC.Issuer == "" {
		r.fail("OA_OIDC_ISSUER is required")
	}
	if c.OIDC.ClientID == "" {
		r.fail("OA_OIDC_CLIENT_ID is required")
	}
	if d := c.Discord; (d.ClientID == "") != (d.ClientSecret == "") || (d.ClientID == "") != (d.BotToken == "") {
		r.fail("set all of OA_DISCORD_CLIENT_ID, OA_DISCORD_CLIENT_SECRET and OA_DISCORD_BOT_TOKEN, or none")
	}
	if c.Sessions.IdleTimeout > c.Sessions.AbsoluteTimeout {
		r.fail("OA_SESSION_IDLE_TIMEOUT must not exceed OA_SESSION_ABSOLUTE_TIMEOUT")
	}
	c.PublicURL = r.publicURL("OA_PUBLIC_URL", c.InsecureDev)
	if len(r.errs) > 0 {
		return Config{}, errors.Join(r.errs...)
	}
	return c, nil
}

// Database is where the service keeps its state, and the roles it uses.
type Database struct {
	// URL connects as the service's role, which runs every query.
	URL string
	// OwnerURL connects as the role that owns the schema and runs
	// migrations. Empty means the service's role owns it too, so the
	// service could rewrite its own audit trail (ADR-0004).
	OwnerURL string
}

// MigrationURL is the URL migrations run with.
func (d Database) MigrationURL() string {
	if d.OwnerURL != "" {
		return d.OwnerURL
	}
	return d.URL
}

// Gate is the MCP Gate's deployment configuration. What it fronts is in its
// own file, which the gate package reads.
type Gate struct {
	Workload    *Workload
	ConfigFile  string
	Addr        string
	MetricsAddr string
	LogLevel    slog.Level
}

// The MCP Gate's defaults.
const (
	DefaultGateConfig = "/etc/open-approval/gate.yaml"
	DefaultGateAddr   = ":8090"
)

// LoadGate reads the MCP Gate's settings.
func LoadGate(getenv func(string) string) (Gate, error) {
	r := reader{getenv: getenv}
	g := Gate{
		Workload:    r.workload(true),
		ConfigFile:  r.str("OA_GATE_CONFIG", DefaultGateConfig),
		Addr:        r.str("OA_GATE_ADDR", DefaultGateAddr),
		MetricsAddr: r.str("OA_METRICS_ADDR", DefaultMetricsAddr),
		LogLevel:    r.level("OA_LOG_LEVEL"),
	}
	return g, errors.Join(r.errs...)
}

// LoadDatabase reads only the database settings, for commands that need
// nothing else.
func LoadDatabase(getenv func(string) string) (Database, error) {
	r := reader{getenv: getenv}
	d := r.database()
	return d, errors.Join(r.errs...)
}

func (r *reader) database() Database {
	return Database{
		URL:      r.secret("OA_DATABASE_URL", true),
		OwnerURL: r.secret("OA_MIGRATION_DATABASE_URL", false),
	}
}

type reader struct {
	getenv func(string) string
	errs   []error
}

func (r *reader) fail(format string, args ...any) {
	r.errs = append(r.errs, fmt.Errorf(format, args...))
}

func (r *reader) str(key, def string) string {
	if v := strings.TrimSpace(r.getenv(key)); v != "" {
		return v
	}
	return def
}

func (r *reader) secret(key string, required bool) string {
	direct, file := r.getenv(key), r.getenv(key+"_FILE")
	switch {
	case direct != "" && file != "":
		r.fail("set only one of %s and %s_FILE", key, key)
		return ""
	case file != "":
		b, err := os.ReadFile(file) //nolint:gosec // the operator names the secret file
		if err != nil {
			r.fail("%s_FILE: %v", key, err)
			return ""
		}
		v := strings.TrimSpace(string(b))
		if v == "" {
			r.fail("%s_FILE names an empty file", key)
		}
		return v
	case direct == "" && required:
		r.fail("%s (or %s_FILE) is required", key, key)
	}
	return direct
}

func (r *reader) boolean(key string, def bool) bool {
	v := strings.TrimSpace(r.getenv(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		r.fail("%s must be true or false, got %q", key, v)
	}
	return b
}

func (r *reader) positiveInt(key string, def int) int {
	v := strings.TrimSpace(r.getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		r.fail("%s must be a positive integer, got %q", key, v)
	}
	return n
}

func (r *reader) duration(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(r.getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		r.fail("%s must be a positive duration such as 8h, got %q", key, v)
		return def
	}
	return d
}

// retention reads how long audit events are kept: whole days such as 400d,
// or a duration such as 9600h. It is never under MinRetention.
func (r *reader) retention(key string) time.Duration {
	v := strings.TrimSpace(r.getenv(key))
	if v == "" {
		return DefaultRetention
	}
	var d time.Duration
	if days, ok := strings.CutSuffix(v, "d"); ok {
		// Days past what a time.Duration holds would wrap round.
		n, err := strconv.ParseInt(days, 10, 64)
		if err != nil || n < 0 || n > int64(math.MaxInt64/Day) {
			n = -1
		}
		d = time.Duration(n) * Day
	} else if parsed, err := time.ParseDuration(v); err == nil {
		d = parsed
	} else {
		d = -1
	}
	if d < MinRetention {
		r.fail("%s must be at least 30d (days, or a duration such as 720h), got %q", key, v)
		return DefaultRetention
	}
	return d
}

func (r *reader) level(key string) slog.Level {
	v := strings.TrimSpace(r.getenv(key))
	if v == "" {
		return slog.LevelInfo
	}
	var l slog.Level
	if err := l.UnmarshalText([]byte(v)); err != nil {
		r.fail("%s must be debug, info, warn or error, got %q", key, v)
	}
	return l
}

func (r *reader) publicURL(key string, insecure bool) *url.URL {
	v := strings.TrimSpace(r.getenv(key))
	if v == "" {
		r.fail("%s is required", key)
		return nil
	}
	u, err := url.Parse(strings.TrimRight(v, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		r.fail("%s must be an absolute http(s) URL, got %q", key, v)
		return nil
	}
	if u.Scheme != "https" && !insecure {
		r.fail("%s must use https; set OA_INSECURE_DEV=true only for local development", key)
		return nil
	}
	if u.RawQuery != "" || u.Fragment != "" {
		r.fail("%s must not have a query or fragment", key)
		return nil
	}
	return u
}

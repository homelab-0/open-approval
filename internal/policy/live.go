package policy

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/homelab-0/open-approval/internal/audit"
	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

// Version is one of a Tenant's Policy documents, as stored: identified by
// the SHA-256 of the document and numbered per Tenant in the order first
// loaded.
type Version struct {
	Number   int64
	Hash     string
	Source   string
	Document string
	LoadedAt time.Time
}

// Version is the Tenant's Policy version.
func (t *Tenant) Version() Version { return t.version }

// Live is the Policy in force. Each request takes the Set it uses from
// Current once, so it sees one version of each Tenant's Policy throughout.
type Live struct {
	opts LiveOptions
	cur  atomic.Pointer[Set]
	// logged is the invalid document last logged per source, so each is
	// logged once. Only reload uses it.
	logged map[string]string
	// unsettled are the slugs of the Tenants whose Loaded failed, to call
	// again with their Policy in force at each reload until it succeeds.
	// Only NewLive and Run use it.
	unsettled map[string]bool
}

// LiveOptions are what Live needs to reload the Policy directory.
type LiveOptions struct {
	PolicyDispatch   bool
	ClientID         string
	SessionIdle      time.Duration
	Dir              string
	DeploymentIssuer string
	Pool             *pgxpool.Pool
	Clock            clock.Clock
	Log              *slog.Logger
	// Loaded, if set, is called with each Tenant once its Policy is put in
	// force: at start and after each reload that changes it. If it fails, it
	// is called again with the Tenant's Policy in force at each reload until
	// it succeeds.
	Loaded func(context.Context, *Tenant) error
}

// keepingInForce ends a log message about a reload that changed nothing.
const keepingInForce = "; keeping the Policy in force"

// NewLive stores each Tenant's document as a version, unless that document
// is already stored, and puts set, as Load read it from opts.Dir, in force.
func NewLive(ctx context.Context, set *Set, opts LiveOptions) (*Live, error) {
	l := &Live{opts: opts, logged: map[string]string{}, unsettled: map[string]bool{}}
	var tenants []*Tenant
	for _, slug := range sortedKeys(set.tenants) {
		tenants = append(tenants, set.tenants[slug])
	}
	if _, err := l.recordAll(ctx, tenants); err != nil {
		return nil, err
	}
	l.cur.Store(set)
	l.loaded(ctx, tenants)
	return l, nil
}

// loaded tells opts.Loaded of each Tenant just put in force, noting those
// it fails for.
func (l *Live) loaded(ctx context.Context, tenants []*Tenant) {
	if l.opts.Loaded == nil {
		return
	}
	for _, t := range tenants {
		if err := l.opts.Loaded(ctx, t); err != nil {
			l.opts.Log.Error("acting on a loaded policy failed; retrying at the next reload", "tenant", t.Slug, "error", err.Error())
			l.unsettled[t.Slug] = true
		} else {
			delete(l.unsettled, t.Slug)
		}
	}
}

// retryLoaded tells opts.Loaded again of each Tenant it last failed for,
// with the Tenant's Policy in force now.
func (l *Live) retryLoaded(ctx context.Context) {
	var tenants []*Tenant
	for _, slug := range sortedKeys(l.unsettled) {
		if t, ok := l.Current().tenants[slug]; ok {
			tenants = append(tenants, t)
		} else {
			delete(l.unsettled, slug)
		}
	}
	l.loaded(ctx, tenants)
}

// Current is the Set in force.
func (l *Live) Current() *Set { return l.cur.Load() }

// Run reloads the Policy directory every interval until ctx ends.
func (l *Live) Run(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			l.reload(ctx)
			l.retryLoaded(ctx)
		}
	}
}

// reload reads the Policy directory again. Each Tenant whose document
// changed is checked on its own and, if valid, stored as a version and put
// in force. A Tenant whose document is invalid, collides with another
// Tenant's, or is missing keeps its last good version. A file cannot switch
// to another Tenant while running, but a Tenant can move to another file.
func (l *Live) reload(ctx context.Context) {
	files, err := policyFiles(l.opts.Dir)
	if err != nil {
		l.opts.Log.Error("policy reload failed"+keepingInForce, "error", err.Error())
		return
	}
	prev := map[string]*Tenant{}
	for _, t := range l.Current().tenants {
		prev[t.version.Source] = t
	}
	var unchanged, changed []*Tenant
	keep := func(source string) {
		if p := prev[source]; p != nil {
			unchanged = append(unchanged, p)
		}
	}
	seen := map[string]bool{}
	for _, f := range files {
		seen[f] = true
		raw, err := os.ReadFile(f) //nolint:gosec // files come from the operator's Policy directory
		if err != nil {
			l.opts.Log.Error("policy file unreadable; keeping its last good version", "source", f, "error", err.Error())
			keep(f)
			continue
		}
		hash := hashOf(raw)
		p := prev[f]
		if p != nil && p.version.Hash == hash {
			keep(f)
			continue
		}
		t, errs := parsePolicy(f, raw, l.opts.PolicyDispatch)
		if len(errs) == 0 && p != nil && t.Slug != p.Slug {
			errs = []error{fmt.Errorf("%s: tenant %q can't become %q while running; restart to rename it", filepath.Base(f), p.Slug, t.Slug)}
		}
		if len(errs) > 0 {
			l.reject(ctx, f, hash, errs, p)
			keep(f)
			continue
		}
		changed = append(changed, t)
	}
	inChanged := map[string]bool{}
	for _, t := range changed {
		inChanged[t.Slug] = true
	}
	// A Tenant whose file moved is replaced by its new file, or falls back
	// to its last good version if that is rejected.
	movedFrom := map[string]*Tenant{}
	for _, src := range sortedKeys(prev) {
		switch {
		case seen[src]:
		case inChanged[prev[src].Slug]:
			l.opts.Log.Info("policy file moved", "tenant", prev[src].Slug, "from", src)
			movedFrom[prev[src].Slug] = prev[src]
		default:
			l.opts.Log.Warn("policy file is missing; keeping its last good version", "source", src)
			keep(src)
		}
	}
	lastGood := func(t *Tenant) *Tenant {
		if p := prev[t.version.Source]; p != nil {
			return p
		}
		return movedFrom[t.Slug]
	}
	for {
		set, loaded := l.assembleChanges(ctx, unchanged, changed, lastGood)
		if len(loaded) == 0 {
			return
		}
		moved, err := l.recordAll(ctx, loaded)
		var m registrationError
		switch {
		case errors.As(err, &m):
			// The binding or revision conflicts with durable state.
			p := lastGood(moved)
			l.reject(ctx, moved.version.Source, moved.version.Hash, m, p)
			if p != nil {
				unchanged = append(unchanged, p)
			}
			changed = slices.DeleteFunc(loaded, func(t *Tenant) bool { return t == moved })
			continue
		case err != nil:
			l.opts.Log.Error("policy reload failed"+keepingInForce, "error", err.Error())
			return
		}
		for _, t := range loaded {
			delete(l.logged, t.version.Source)
			l.opts.Log.Info("policy loaded", "tenant", t.Slug, "version", t.version.Number, "source", t.version.Source)
		}
		l.cur.Store(set)
		l.loaded(ctx, loaded)
		return
	}
}

// Check all Integration ownership before committing any irreversible
// changes. Replicas take locks in the same order regardless of file names.
func (l *Live) recordAll(ctx context.Context, tenants []*Tenant) (*Tenant, error) {
	ordered := slices.Clone(tenants)
	slices.SortFunc(ordered, func(a, b *Tenant) int { return cmp.Compare(a.Slug, b.Slug) })
	var failed *Tenant
	err := store.BeginFunc(ctx, l.opts.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		for _, t := range ordered {
			if err := l.bind(ctx, q, t); err != nil {
				failed = t
				return err
			}
		}
		for _, t := range ordered {
			if err := l.record(ctx, tx, t); err != nil {
				failed = t
				return err
			}
			var prepared *int64
			if t.exactRules != nil {
				if l.opts.PolicyDispatch {
					if err := t.checkEnrollment(ctx, tx); err != nil {
						failed = t
						return err
					}
				}
				prepared = &t.version.Number
			}
			// A reviewed-only startup before activation cancels preparation.
			// After activation row security fences that writer entirely.
			if _, err := tx.Exec(ctx, `UPDATE runtime_sets SET operation_policy=$2
 WHERE tenant=$1 AND operation_policy IS DISTINCT FROM $2::bigint`, t.Slug, prepared); err != nil {
				return err
			}
			if err := t.reconcilePeople(ctx, tx, l.opts.DeploymentIssuer); err != nil {
				failed = t
				return err
			}
			epoch, err := q.SetRoleSource(ctx, db.SetRoleSourceParams{Tenant: t.Slug, Oidc: t.OIDCRoles})
			if err != nil {
				failed = t
				return err
			}
			t.RoleEpoch = epoch
			t.roles = roleConfig{client: l.opts.ClientID, issuer: l.opts.DeploymentIssuer, idle: l.opts.SessionIdle, clock: l.opts.Clock}
		}
		return nil
	})
	return failed, err
}

// assembleChanges builds a Set from the unchanged Tenants and the changed
// ones that fit beside them. A changed Tenant that collides is rejected and
// falls back to lastGood, if it had one. It returns the changes that went in.
func (l *Live) assembleChanges(ctx context.Context, unchanged, changed []*Tenant, lastGood func(*Tenant) *Tenant) (*Set, []*Tenant) {
	for {
		set, rejected := assemble(append(append([]*Tenant{}, unchanged...), changed...), l.opts.DeploymentIssuer)
		if len(rejected) == 0 {
			return set, changed
		}
		var fits []*Tenant
		for _, t := range changed {
			src := t.version.Source
			errs, ok := rejected[src]
			if !ok {
				fits = append(fits, t)
				continue
			}
			p := lastGood(t)
			l.reject(ctx, src, t.version.Hash, errs, p)
			if p != nil {
				unchanged = append(unchanged, p)
			}
		}
		if len(fits) == len(changed) {
			// Only unchanged Tenants collide, which the Set in force rules out.
			l.opts.Log.Error("policy reload failed"+keepingInForce, "error", errors.Join(flatten(rejected)...).Error())
			return nil, nil
		}
		changed = fits
	}
}

// reject reports an invalid Policy document, which hashes to hash: logged
// once, and recorded once as policy.rejected on its Tenant's chain, or the
// deployment's if it never had a valid version. Its Tenant keeps its last
// good version.
func (l *Live) reject(ctx context.Context, source, hash string, errs []error, prev *Tenant) {
	reason := errors.Join(errs...).Error()
	if l.logged[source] != hash {
		msg := "policy file rejected; it never had a valid version"
		if prev != nil {
			msg = "policy file rejected; keeping its last good version"
		}
		l.opts.Log.Error(msg, "source", source, "error", reason)
		l.logged[source] = hash
	}
	chain := audit.DeploymentChain
	if prev != nil {
		chain = prev.Slug
	}
	now := l.opts.Clock.Now()
	err := store.BeginFunc(ctx, l.opts.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		n, err := q.InsertPolicyRejection(ctx, db.InsertPolicyRejectionParams{Source: source, Hash: hash, RejectedAt: now})
		if err != nil || n == 0 {
			return err
		}
		return audit.Append(ctx, q, audit.Event{
			Tenant: chain, Type: audit.PolicyRejected, OccurredAt: now,
			Actor:  audit.Actor{Kind: audit.ActorSystem, ID: "policy"},
			Reason: reason,
			Data:   map[string]string{"hash": hash, "source": source},
		})
	})
	if err != nil {
		l.opts.Log.Error("recording a policy rejection failed", "source", source, "error", err.Error())
	}
}

// registrationError rejects one Tenant document without losing the last good Policy.
type registrationError []error

func (m registrationError) Error() string { return errors.Join(m...).Error() }

// flatten lists every Tenant's problems, in source order.
func flatten(m map[string][]error) []error {
	var out []error
	for _, k := range sortedKeys(m) {
		out = append(out, m[k]...)
	}
	return out
}

// hashOf is a document's SHA-256, in hex: its version's identity.
func hashOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (l *Live) bind(ctx context.Context, q *db.Queries, t *Tenant) error {
	v := &t.version
	if err := q.LockPolicyTenant(ctx, t.Slug); err != nil {
		return err
	}
	var moved registrationError
	for _, id := range sortedKeys(t.integrations) {
		owner, err := q.BindIntegration(ctx, db.BindIntegrationParams{Integration: id, Tenant: t.Slug, BoundAt: l.opts.Clock.Now()})
		if err != nil {
			return err
		}
		if owner != t.Slug {
			moved = append(moved, fmt.Errorf("%s: integration %q belongs to tenant %q; an Integration never moves to another Tenant",
				filepath.Base(v.Source), id, owner))
		}
	}
	if moved != nil {
		return moved
	}
	return nil
}

func (l *Live) record(ctx context.Context, tx pgx.Tx, t *Tenant) error {
	v := &t.version
	q := db.New(tx)
	row, err := q.FindPolicyVersion(ctx, db.FindPolicyVersionParams{Tenant: t.Slug, Hash: v.Hash})
	if err == nil {
		v.Number, v.LoadedAt = row.Version, row.LoadedAt
		return t.reconcile(ctx, tx, l.opts.Clock.Now())
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	row, err = q.InsertPolicyVersion(ctx, db.InsertPolicyVersionParams{
		Tenant: t.Slug, Hash: v.Hash, Source: v.Source, Document: v.Document, LoadedAt: l.opts.Clock.Now(),
	})
	if err != nil {
		return err
	}
	v.Number, v.LoadedAt = row.Version, row.LoadedAt
	if err := t.reconcile(ctx, tx, l.opts.Clock.Now()); err != nil {
		return err
	}
	return audit.Append(ctx, q, audit.Event{
		Tenant: t.Slug, Type: audit.PolicyLoaded, OccurredAt: row.LoadedAt,
		Actor:         audit.Actor{Kind: audit.ActorSystem, ID: "policy"},
		PolicyVersion: &v.Number,
		Data:          map[string]string{"hash": v.Hash, "source": v.Source},
	})
}

package inbox

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/homelab-0/open-approval/internal/store/db"
)

const roleLifetime = 15 * time.Minute

// applyProfile is called only after ID token verification, nonce validation
// and resolution of an enrolled Person. Names are display data only.
func applyProfile(ctx context.Context, q *db.Queries, id *oidc.IDToken, session *db.InsertSessionParams) error {
	var claims map[string]json.RawMessage
	if err := id.Claims(&claims); err != nil {
		return err
	}
	for _, key := range []string{"name", "preferred_username"} {
		var name string
		if json.Unmarshal(claims[key], &name) != nil {
			continue
		}
		name = strings.TrimSpace(name)
		if name != "" && len(name) <= 512 && strings.IndexFunc(name, unicode.IsControl) < 0 {
			session.DisplayName = name
			break
		}
	}
	if session.RoleClient == "" {
		return nil
	}
	now := session.CreatedAt
	if id.IssuedAt.IsZero() || id.IssuedAt.After(now.Add(time.Minute)) {
		return errors.New("invalid role assertion issue time")
	}

	for _, bound := range []time.Time{id.Expiry, id.IssuedAt.Add(roleLifetime), now.Add(roleLifetime)} {
		if bound.Before(session.ExpiresAt) {
			session.ExpiresAt = bound
		}
	}
	if !session.ExpiresAt.After(now) {
		return errors.New("expired role assertion")
	}
	// The roles claim must be a JSON array of strings. Never trust groups,
	// directory roles, substring matches or partially decoded arrays.
	var roles []any
	if err := json.Unmarshal(claims["roles"], &roles); err == nil && !slices.ContainsFunc(roles, func(v any) bool { _, ok := v.(string); return !ok }) {
		session.IsAdmin = slices.Contains(roles, any("OpenApproval.Admin"))
		session.IsReviewer = slices.Contains(roles, any("OpenApproval.Reviewer"))
	}
	accepted, err := q.AcceptRoleAssertion(ctx, db.AcceptRoleAssertionParams{
		PersonID: *session.PersonID, IssuedAt: id.IssuedAt, IsAdmin: session.IsAdmin, IsReviewer: session.IsReviewer,
	})
	if err != nil {
		return err
	}
	session.IsAdmin, session.IsReviewer = accepted.IsAdmin, accepted.IsReviewer
	return q.EndConflictingSessions(ctx, db.EndConflictingSessionsParams{
		PersonID: session.PersonID, RoleClient: session.RoleClient, IsAdmin: session.IsAdmin, IsReviewer: session.IsReviewer,
	})
}

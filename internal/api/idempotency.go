package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/homelab-0/open-approval/internal/api/gen"
	"github.com/homelab-0/open-approval/internal/approval"
	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/store"
	"github.com/homelab-0/open-approval/internal/store/db"
)

const (
	idempotencyTTL = 24 * time.Hour
	// maxBodyBytes comfortably exceeds the largest Invocation the contract
	// allows, even with every character JSON-escaped.
	maxBodyBytes = 1 << 20
	maxKeyLength = 255
	// duplicateWait bounds how long a duplicate waits for the first request
	// with its key (which may long-poll for up to 50 s) before giving up.
	duplicateWait = "90s"
	storeTimeout  = 5 * time.Second
)

// idempotent requires an Idempotency-Key on every POST and makes the first
// request with a key the only one that runs.
//
// The key's claim is a row inserted in a transaction held open for the whole
// request, and the operation itself runs inside that transaction (see
// store.WithTx). Its effects, the claim and the stored response therefore
// commit together, on one connection. A concurrent duplicate blocks on the
// claim row, then replays the committed response. If the request fails with a
// 5xx, the process dies or the commit fails, everything rolls back and the
// key is free again: a retry runs anew, with nothing to repeat.
//
// The same key with a different endpoint or body is a 409. The query (only
// wait) is not part of a request's identity.
//
// An Authorization that waits for a Decision reserves its key first (see
// awaitBeforeClaim), and its claim takes the reservation over.
func (s *server) idempotent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			if s.permitsLegacy(w, r, nil) {
				next.ServeHTTP(w, r)
			}
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if key == "" || len(key) > maxKeyLength {
			httpx.WriteProblem(w, http.StatusBadRequest, "invalid_request", "An Idempotency-Key header of 1 to 255 characters is required on every POST.", nil)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			httpx.WriteProblem(w, http.StatusUnprocessableEntity, "invalid_request", "The body is larger than 1 MiB or unreadable.", nil)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if !s.permitsLegacy(w, r, body) {
			return
		}
		hash := requestHash(r, body)
		integ := integrationFrom(r.Context()).ID
		ctx := r.Context()

		// A key already answered replays at once, without waiting or acting.
		if stored, err := db.New(s.Pool).GetIdempotencyKey(ctx, db.GetIdempotencyKeyParams{Integration: integ, Key: key}); err == nil &&
			stored.Status != nil && s.Clock.Now().Before(stored.ExpiresAt) {
			s.replay(w, r, stored, hash, body, nil)
			return
		}
		s.awaitBeforeClaim(r, body, key, hash)

		tx, err := s.Pool.Begin(ctx)
		if err != nil {
			s.unavailable(w, r, "idempotency store failed", err)
			return
		}
		defer func() {
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
			defer cancel()
			_ = tx.Rollback(rbCtx) // a no-op after Commit
		}()
		q := db.New(tx)

		stored, claimed, err := s.claimKey(ctx, tx, q, integ, key, hash)
		var pgErr *pgconn.PgError
		switch {
		case errors.As(err, &pgErr) && pgErr.Code == "55P03": // lock_not_available
			httpx.WriteProblem(w, http.StatusConflict, "idempotency_conflict", "A request with this Idempotency-Key is still in progress.", nil)
			return
		case err != nil:
			s.unavailable(w, r, "idempotency store failed", err)
			return
		case !claimed:
			s.replay(w, r, stored, hash, body, tx)
			return
		}

		rec := &recorder{header: http.Header{}, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(store.WithTx(ctx, tx)))

		if rec.status < 500 {
			// Give storage its own deadline, however long the request took,
			// and let it finish even if the client has gone away.
			storeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
			status := int32(rec.status) //nolint:gosec // an HTTP status code
			ct := rec.header.Get("Content-Type")
			err := q.CompleteIdempotencyKey(storeCtx, db.CompleteIdempotencyKeyParams{
				Integration: integ, Key: key, Status: &status, ContentType: &ct, Body: rec.body.Bytes(),
			})
			if err == nil {
				err = tx.Commit(storeCtx)
			}
			cancel()
			if err != nil {
				// The handler's work rolled back with the key, so its answer
				// would describe what never happened. A retry runs again.
				s.unavailable(w, r, "idempotency store failed", err)
				return
			}
		}
		for k, v := range rec.header {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(rec.body.Bytes())
	})
}

// replay answers with a completed request's stored response, or 409 if the
// key was used for a different request.
func (s *server) replay(w http.ResponseWriter, r *http.Request, stored db.IdempotencyKey, hash, body []byte, tx pgx.Tx) {
	if !bytes.Equal(stored.RequestHash, hash) {
		httpx.WriteProblem(w, http.StatusConflict, "idempotency_conflict", "This Idempotency-Key was already used for a different request.", nil)
		return
	}
	// A retry can recover an already consumed one-time Grant, but a
	// previously issued success cannot bypass later revocation.
	ctx := r.Context()
	if *stored.Status == http.StatusOK && ctx.Value(routeKey{}).(matchedRoute).route.Operation.OperationID == "authorize" {
		var req gen.AuthorizeRequest
		var auth gen.Authorization
		if json.Unmarshal(body, &req) != nil || json.Unmarshal(stored.Body, &auth) != nil {
			s.unavailable(w, r, "invalid replay data", errors.New("cannot decode Authorization"))
			return
		}
		if tx != nil {
			ctx = store.WithTx(ctx, tx)
		}
		var allowed bool
		err := store.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			q := db.New(tx)
			integ := integrationFrom(ctx)
			current, err := integ.Tenant.CurrentRegistration(ctx, q)
			if err != nil || !current {
				return err
			}
			id := req.Invocation.RuntimeId
			active, err := integ.Tenant.RuntimeAvailable(ctx, q, integ.ID, id)
			if err != nil || !active {
				return err
			}
			if err := q.LockRuntime(ctx, db.LockRuntimeParams{Integration: integ.ID, RuntimeID: id}); err != nil {
				return err
			}
			now := s.Clock.Now()
			active, err = q.CredentialActive(ctx, db.CredentialActiveParams{Integration: integ.ID, RuntimeID: id, CredentialID: req.Invocation.CredentialId, Now: now})
			if err != nil || !active {
				return err
			}
			allowed, err = q.ReplayAllowed(ctx, db.ReplayAllowedParams{Integration: integ.ID, RuntimeID: id, ID: auth.Id, Now: now})
			return err
		})
		if err != nil {
			s.unavailable(w, r, "replay check failed", err)
			return
		}
		if !allowed {
			httpx.WriteProblem(w, http.StatusForbidden, "runtime_disabled", "The earlier Authorization is no longer usable.", nil)
			return
		}
	}
	if stored.ContentType != nil {
		w.Header().Set("Content-Type", *stored.ContentType)
	}
	w.Header().Set("Idempotent-Replayed", "true")
	w.WriteHeader(int(*stored.Status))
	_, _ = w.Write(stored.Body)
}

// awaitBeforeClaim lets an Authorization that asks to wait do its waiting
// before its key is claimed: a claimed key holds a transaction, and so a
// database connection, and long-polls holding those could use up the pool.
//
// In one short transaction it reserves the key and opens (or finds) the
// Approval Request, so a call holding the key for another request opens
// nothing. It then polls for a Decision, holding nothing, and the
// Authorization runs as usual. A request the contract rejects doesn't wait:
// the handler answers it. So does one whose key is taken, or whose
// Invocation needs no wait.
func (s *server) awaitBeforeClaim(r *http.Request, body []byte, key string, hash []byte) {
	m := r.Context().Value(routeKey{}).(matchedRoute)
	wait, err := strconv.Atoi(r.URL.Query().Get("wait"))
	if m.route.Operation.OperationID != "authorize" || err != nil || wait <= 0 {
		return
	}
	defer func() { r.Body = io.NopCloser(bytes.NewReader(body)) }()
	if checkRequest(r) != "" {
		return
	}
	var req gen.AuthorizeRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil {
		return
	}
	ctx, integ := r.Context(), integrationFrom(r.Context())
	id, ok, err := s.reserveAndOpen(ctx, integ, key, hash, toInvocation(req.Invocation, req.SuggestedShape))
	if err == nil && ok {
		_, err = s.Service.Await(ctx, integ, id, time.Duration(wait)*time.Second)
	}
	if err != nil && ctx.Err() == nil {
		// The Authorization that follows meets the same trouble and answers it.
		s.Log.Warn("waiting for a decision failed", "request_id", httpx.RequestID(ctx), "error", err.Error())
	}
}

// reserveAndOpen reserves the key and opens (or finds) the Approval Request
// the Invocation would wait on, committing both. ok is false, and nothing is
// committed, if the key is taken or there is nothing to wait on.
func (s *server) reserveAndOpen(ctx context.Context, integ *policy.Integration, key string, hash []byte, inv approval.Invocation) (id uuid.UUID, ok bool, err error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return id, false, err
	}
	defer func() {
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
		defer cancel()
		_ = tx.Rollback(rbCtx) // a no-op after Commit
	}()
	_, claimed, err := s.claimKey(ctx, tx, db.New(tx), integ.ID, key, hash)
	if err != nil || !claimed {
		return id, false, err
	}
	if id, ok, err = s.Service.OpenToWait(store.WithTx(ctx, tx), integ, inv); err != nil || !ok {
		return id, false, err
	}
	return id, true, tx.Commit(ctx)
}

// claimKey inserts the key's claim in tx, waiting for any in-flight request
// with the same key, or takes over the key's reservation for the same
// request. claimed is false when another request holds the key, or a
// completed one did; stored is then its record.
func (s *server) claimKey(ctx context.Context, tx pgx.Tx, q *db.Queries, integ, key string, hash []byte) (stored db.IdempotencyKey, claimed bool, err error) {
	if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '"+duplicateWait+"'"); err != nil {
		return stored, false, err
	}
	now := s.Clock.Now()
	if err := q.DeleteExpiredIdempotencyKey(ctx, db.DeleteExpiredIdempotencyKeyParams{Integration: integ, Key: key, Now: now}); err != nil {
		return stored, false, err
	}
	n, err := q.ClaimIdempotencyKey(ctx, db.ClaimIdempotencyKeyParams{
		Integration: integ, Key: key, RequestHash: hash, CreatedAt: now, ExpiresAt: now.Add(idempotencyTTL),
	})
	if err != nil || n == 1 {
		return stored, n == 1, err
	}
	stored, err = q.LockIdempotencyKey(ctx, db.LockIdempotencyKeyParams{Integration: integ, Key: key})
	if err != nil {
		return stored, false, err
	}
	return stored, stored.Status == nil && bytes.Equal(stored.RequestHash, hash), nil
}

// requestHash binds a key to the endpoint and body it was first used with.
func requestHash(r *http.Request, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(r.Method))
	h.Write([]byte{0})
	h.Write([]byte(r.URL.EscapedPath()))
	h.Write([]byte{0})
	h.Write(body)
	return h.Sum(nil)
}

type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
	wrote  bool
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(code int) {
	if !r.wrote {
		r.status, r.wrote = code, true
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.body.Write(b)
}

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/homelab-0/open-approval/internal/httpx"
	"github.com/homelab-0/open-approval/internal/store/db"
)

const (
	idempotencyTTL = 24 * time.Hour
	// abandonedAfter exceeds the longest a request can run (the listener's
	// write timeout), so an in-progress claim this old was abandoned.
	abandonedAfter = 2 * time.Minute
	maxBodyBytes   = 64 << 10
	maxKeyLength   = 255
)

// idempotent requires an Idempotency-Key on every POST. The first request
// with a key claims it; the response is stored and replayed for the same key
// and body; the same key with a different request is a 409. A 5xx is never
// stored, so a retry after an outage runs again, and a claim abandoned in
// flight becomes reclaimable after abandonedAfter.
func (s *server) idempotent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if key == "" || len(key) > maxKeyLength {
			httpx.WriteProblem(w, http.StatusBadRequest, "invalid_request", "An Idempotency-Key header of 1 to 255 characters is required on every POST.", nil)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			httpx.WriteProblem(w, http.StatusUnprocessableEntity, "invalid_request", "The body is too large or unreadable.", nil)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		hash := requestHash(r, body)
		integ := integrationFrom(r.Context()).ID
		ctx := r.Context()

		stored, claimed, err := s.claimKey(ctx, integ, key, hash)
		if err != nil {
			s.unavailable(w, r, "idempotency store failed", err)
			return
		}
		if !claimed {
			switch {
			case !bytes.Equal(stored.RequestHash, hash):
				httpx.WriteProblem(w, http.StatusConflict, "idempotency_conflict", "This Idempotency-Key was already used for a different request.", nil)
			case stored.Status == nil:
				httpx.WriteProblem(w, http.StatusConflict, "idempotency_conflict", "A request with this Idempotency-Key is still in progress.", nil)
			default:
				if stored.ContentType != nil {
					w.Header().Set("Content-Type", *stored.ContentType)
				}
				w.Header().Set("Idempotent-Replayed", "true")
				w.WriteHeader(int(*stored.Status))
				_, _ = w.Write(stored.Body)
			}
			return
		}

		// Store or release with a context that survives the client going away.
		storeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		q := s.Queries
		release := func() error {
			return q.ReleaseIdempotencyKey(storeCtx, db.ReleaseIdempotencyKeyParams{Integration: integ, Key: key})
		}

		rec := &recorder{header: http.Header{}, status: http.StatusOK}
		func() {
			defer func() {
				if p := recover(); p != nil {
					_ = release()
					panic(p)
				}
			}()
			next.ServeHTTP(rec, r)
		}()
		if rec.status >= 500 {
			err = release()
		} else {
			status := int32(rec.status) //nolint:gosec // an HTTP status code
			ct := rec.header.Get("Content-Type")
			err = q.CompleteIdempotencyKey(storeCtx, db.CompleteIdempotencyKeyParams{
				Integration: integ, Key: key, Status: &status, ContentType: &ct, Body: rec.body.Bytes(),
			})
		}
		if err != nil {
			s.Log.Error("idempotency store failed", "request_id", httpx.RequestID(ctx), "error", err.Error())
			_ = release()
		}
		for k, v := range rec.header {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(rec.body.Bytes())
	})
}

func (s *server) claimKey(ctx context.Context, integ, key string, hash []byte) (db.IdempotencyKey, bool, error) {
	now := s.Clock.Now()
	q := s.Queries
	if err := q.DeleteReclaimableIdempotencyKey(ctx, db.DeleteReclaimableIdempotencyKeyParams{
		Integration: integ, Key: key, Now: now, AbandonedBefore: now.Add(-abandonedAfter),
	}); err != nil {
		return db.IdempotencyKey{}, false, err
	}
	n, err := q.ClaimIdempotencyKey(ctx, db.ClaimIdempotencyKeyParams{
		Integration: integ, Key: key, RequestHash: hash, CreatedAt: now, ExpiresAt: now.Add(idempotencyTTL),
	})
	if err != nil {
		return db.IdempotencyKey{}, false, err
	}
	if n == 1 {
		return db.IdempotencyKey{}, true, nil
	}
	stored, err := q.GetIdempotencyKey(ctx, db.GetIdempotencyKeyParams{Integration: integ, Key: key})
	if errors.Is(err, pgx.ErrNoRows) {
		// Released between our claim and read; the Integration may retry.
		return db.IdempotencyKey{RequestHash: hash}, false, nil
	}
	return stored, false, err
}

// requestHash binds a key to the endpoint and body it was first used with.
// The query (only wait) is left out: a retry may wait differently.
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

// Package protected defines the wire contract between an authenticated MCP
// Gate and the v2 Integration API. It contains no bearer credential fields.
package protected

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

type Invocation struct {
	Runtime    string  `json:"runtime_id"`
	Connection string  `json:"connection"`
	Account    string  `json:"account"`
	Action     string  `json:"action"`
	Resource   *string `json:"resource,omitempty"`
	Permission string  `json:"permission"`
	Digest     string  `json:"digest"`
}

// Evidence describes one observation, never the idempotency identity.
type Evidence struct {
	Gateway      string     `json:"gateway,omitempty"`
	GatewayRoute string     `json:"gateway_route,omitempty"`
	Reference    uuid.UUID  `json:"reference,omitzero"`
	Confirmation string     `json:"confirmation,omitempty"`
	Session      *uuid.UUID `json:"session_id,omitempty"`
	DelegationID string     `json:"delegation_id,omitempty"`
	Attempt      uuid.UUID  `json:"attempt_id"`
	Origin       string     `json:"origin"`
	Binding      string     `json:"binding_id"`
	Revision     int64      `json:"assignment_revision"`
	Route        string     `json:"route"`
	Audience     string     `json:"audience"`
	Verified     time.Time  `json:"verified_at"`
	Expires      time.Time  `json:"expires_at"`
	Digest       string     `json:"digest"`
}

type Call struct {
	Key             string     `json:"key"`
	Invocation      Invocation `json:"invocation"`
	Evidence        Evidence   `json:"evidence"`
	RequestID       uuid.UUID  `json:"request_id,omitzero"`
	AuthorizationID uuid.UUID  `json:"authorization_id,omitzero"`
	Wait            int        `json:"wait_seconds,omitempty"`
}

type Reply struct {
	RequestID       uuid.UUID  `json:"request_id,omitzero"`
	State           string     `json:"state,omitempty"`
	URL             string     `json:"url,omitempty"`
	AuthorizationID uuid.UUID  `json:"authorization_id,omitzero"`
	OutcomeDueBy    *time.Time `json:"outcome_due_by,omitempty"`
}

func Hash(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (e Evidence) Fresh(now time.Time) bool {
	return e.Attempt != uuid.Nil && !e.Verified.After(now) && now.Before(e.Expires) && e.Expires.Sub(e.Verified) <= 5*time.Minute
}

func (c Call) Valid(audience, op string) bool {
	switch op {
	case "approval-requests", "authorizations", "status", "cancel", "dispatch", "result":
	default:
		return false
	}
	if c.Wait < 0 || c.Wait > 50 || c.Wait != 0 && op != "status" || (op == "dispatch" || op == "result") != (c.AuthorizationID != uuid.Nil) {
		return false
	}
	if (op == "status" || op == "cancel") != (c.RequestID != uuid.Nil) {
		return false
	}
	i, e := c.Invocation, c.Evidence
	_, err := hex.DecodeString(i.Digest)
	return len(c.Key) > 0 && len(c.Key) <= 255 && i.Runtime != "" && i.Connection != "" && i.Account != "" &&
		(i.Permission == "read" || i.Permission == "write" || i.Permission == "destructive") &&
		len(i.Digest) == 64 && err == nil && strings.ToLower(i.Digest) == i.Digest &&
		e.Route == i.Connection && e.Audience == audience && e.Digest == Hash(i) && e.Fresh(time.Now())
}

var errMalformed = errors.New("invalid protected message")

// Decode rejects duplicate, case-folded and unknown keys. v2 has only
// fixed-shape objects with lower-case keys, and no null or array fields.
func Decode(raw []byte, dst any) error {
	if !utf8.Valid(raw) {
		return errMalformed
	}
	check := json.NewDecoder(bytes.NewReader(raw))
	if err := object(check, 0); err != nil {
		return err
	}
	if _, err := check.Token(); err != io.EOF {
		return errMalformed
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func object(d *json.Decoder, depth int) error {
	if depth > 1 {
		return errMalformed
	}
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return errMalformed
	}
	seen := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		name, ok := k.(string)
		if err != nil || !ok || name != strings.ToLower(name) || seen[name] {
			return errMalformed
		}
		seen[name] = true
		if name == "invocation" || name == "evidence" {
			if err := object(d, depth+1); err != nil {
				return err
			}
			continue
		}
		v, err := d.Token()
		if err != nil || v == nil {
			return errMalformed
		}
		if _, ok := v.(json.Delim); ok {
			return errMalformed
		}
		if s, ok := v.(string); ok && strings.ContainsAny(s, "\x00\uFFFD") {
			return errMalformed
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return errMalformed
	}
	return nil
}

// Outcome has no workload or session fields. Only the original Gate can
// settle an already dispatched write, including after Runtime retirement.
type Outcome struct {
	AuthorizationID uuid.UUID `json:"authorization_id"`
	Outcome         string    `json:"outcome"`
}

// Route is a non-authorizing readiness check for one configured tool.
// It never opens work, retrieves an existing request, or serves as evidence.
type Route struct {
	Gateway      string `json:"gateway,omitempty"`
	GatewayRoute string `json:"gateway_route,omitempty"`
	DelegationID string `json:"delegation_id,omitempty"`
	Runtime      string `json:"runtime_id"`
	Origin       string `json:"origin"`
	Binding      string `json:"binding_id"`
	Revision     int64  `json:"assignment_revision"`
	Connection   string `json:"connection"`
	Account      string `json:"account"`
	Action       string `json:"action"`
	Permission   string `json:"permission"`
}

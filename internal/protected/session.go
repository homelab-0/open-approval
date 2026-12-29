package protected

import (
	"time"

	"github.com/google/uuid"
)

// SessionQuery never supplies the expected subject, Runtime or call. Those
// must come independently from the authenticated backend's stored intent.
type SessionQuery struct {
	Nonce   uuid.UUID `json:"nonce"`
	Session uuid.UUID `json:"session_id"`
	Attempt uuid.UUID `json:"attempt_id,omitzero"`
}

type SessionAnswer struct {
	SessionQuery
	State    string    `json:"state"`
	Issuer   string    `json:"issuer"`
	Subject  string    `json:"subject"`
	ClientID string    `json:"client_id"`
	Binding  string    `json:"intent_digest,omitempty"`
	Verified time.Time `json:"verified_at"`
	Expires  time.Time `json:"expires_at"`
}

const SessionPath = "/v1/session-checks"
const ProofLifetime = 5 * time.Minute

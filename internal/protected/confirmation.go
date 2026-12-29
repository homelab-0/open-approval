package protected

import (
	"encoding/hex"
	"time"

	"github.com/google/uuid"
)

// Confirmation travels only over the independent Runtime-to-Gate connection.
// The caller must source every field except the challenge from local state.
type Confirmation struct {
	Challenge uuid.UUID `json:"challenge"`
	Reference uuid.UUID `json:"reference"`
	Session   uuid.UUID `json:"session_id"`
	Attempt   uuid.UUID `json:"attempt_id"`
	Key       uuid.UUID `json:"key"`
	Digest    string    `json:"digest"`
}

const ConfirmPath = "/v1/confirm"

// MatchesGateway keeps the shared path disjoint from every other mode.
func (e Evidence) MatchesGateway(id, route, op string) bool {
	if id == "" {
		return e.Gateway == "" && e.GatewayRoute == "" && e.Reference == uuid.Nil && e.Confirmation == ""
	}
	_, err := hex.DecodeString(e.Confirmation)
	return e.Gateway == id && route != "" && route == e.GatewayRoute && e.Session != nil && e.Reference != uuid.Nil && len(e.Confirmation) == 64 && err == nil && e.Expires.Sub(e.Verified) <= 30*time.Second && (op == "authorizations" || op == "dispatch" || op == "result")
}

package callinput

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/gowebpki/jcs"

	"github.com/homelab-0/open-approval/internal/api/gen"
)

// digestIntegration is the `integration` in every digest. open-approval only
// compares digests within one Integration.
const digestIntegration = "mcp-gate"

// Digest is SHA-256 over the JCS form (RFC 8785) of the canonical Invocation.
func Digest(inv gen.Invocation, arguments json.RawMessage) (string, error) {
	doc, err := json.Marshal(struct {
		Version     int             `json:"version"`
		Integration string          `json:"integration"`
		Runtime     string          `json:"runtime"`
		Connection  gen.Connection  `json:"connection"`
		Action      string          `json:"action"`
		Resource    *string         `json:"resource"`
		Input       json.RawMessage `json:"input"`
	}{1, digestIntegration, inv.RuntimeId, inv.Connection, inv.Action.Id, nil, arguments})
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUnsupportedInput, err)
	}
	canonical, err := jcs.Transform(doc)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUnsupportedInput, err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

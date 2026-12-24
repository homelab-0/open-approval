// Package token makes the bearer tokens open-approval's callers present,
// and the SHA-256 hashes that configuration holds in their place.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// IntegrationPrefix marks open-approval Integration tokens, so secret
// scanners can recognize them.
const IntegrationPrefix = "oai_"

// New returns a new 256-bit token with the prefix.
func New(prefix string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// SHA256 is the token's hash as configuration holds it: lowercase hex.
func SHA256(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CredentialID identifies the Gate credential without disclosing its verifier.
func CredentialID(verifier string) string {
	return SHA256("open-approval/gate-credential/v1:" + verifier)
}

// Package credential defines the opt-in contract for the credential Gate.
// It shares the v1 Invocation schema, but never a cached dispatch response.
package credential

//go:generate go tool oapi-codegen -config config.yaml ../../api/credential-v2.yaml

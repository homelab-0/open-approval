// Package api embeds the Integration API's OpenAPI document, the source of
// truth for generated code and request validation.
package api

import _ "embed"

// OpenAPI is the Integration API's OpenAPI document.
//
//go:embed openapi.yaml
var OpenAPI []byte

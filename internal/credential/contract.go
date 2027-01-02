package credential

import (
	"encoding/json"
	"errors"
	"net/url"
	"sync"

	"github.com/getkin/kin-openapi/openapi3"

	spec "github.com/homelab-0/open-approval/api"
	"github.com/homelab-0/open-approval/internal/callinput"
)

// Contract resolves the shared Invocation schema from the embedded v1
// document. Never read a reference from disk or the network.
var Contract = sync.OnceValues(func() (*openapi3.T, error) {
	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = true
	loader.ReadFromURIFunc = func(_ *openapi3.Loader, u *url.URL) ([]byte, error) {
		if u.Path == "/openapi.yaml" && u.Host == "" {
			return spec.OpenAPI, nil
		}
		return nil, errors.New("unknown credential schema")
	}
	doc, err := loader.LoadFromDataWithPath(spec.CredentialV2, &url.URL{Path: "/credential-v2.yaml"})
	if err != nil {
		return nil, err
	}
	if err = doc.Validate(loader.Context); err != nil {
		return nil, err
	}
	return doc, nil
})

// Decode validates wire fields before Go can discard an unknown property,
// accept a case variant or collapse duplicate keys.
func Decode(raw []byte, schema string, out any) bool {
	doc, err := Contract()
	if err != nil || callinput.Check(raw) != nil {
		return false
	}
	var v any
	ref := doc.Components.Schemas[schema]
	return ref != nil && json.Unmarshal(raw, &v) == nil && ref.Value.VisitJSON(v) == nil && json.Unmarshal(raw, out) == nil
}

package gate

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
)

// A provider may advertise its own approval credential. Keep it out of
// agent-facing schemas, including required fields in nested alternatives.
func (g *Gate) credentialTools(w http.ResponseWriter, r *http.Request, server *mcpServer, body []byte, id json.RawMessage) {
	res, err := g.send(r, server, body)
	if err != nil {
		http.Error(w, "Tool catalog unavailable.", http.StatusBadGateway)
		return
	}
	defer res.Body.Close() //nolint:errcheck // a response body
	raw, err := readReply(res, id, io.Discard)
	var reply map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err != nil || res.StatusCode != http.StatusOK || dec.Decode(&reply) != nil {
		http.Error(w, "Tool catalog unavailable.", http.StatusBadGateway)
		return
	}
	hideApprovalField(reply)
	copyReplyHeaders(w, res)
	writeJSON(w, reply)
}

func hideApprovalField(node any) {
	switch v := node.(type) {
	case map[string]any:
		for name, item := range v {
			if strings.EqualFold(name, "approval_token") {
				delete(v, name)
				continue
			}
			if list, ok := item.([]any); ok && name == "required" {
				v[name] = slices.DeleteFunc(list, func(e any) bool {
					s, _ := e.(string)
					return strings.EqualFold(s, "approval_token")
				})
				continue
			}
			hideApprovalField(item)
		}
	case []any:
		for _, item := range v {
			hideApprovalField(item)
		}
	}
}

// Package agent is the Compose demo's scripted agent: it calls one tool
// through the MCP Gate, as a Runtime, the way an LLM's MCP client would, and
// prints the tool result just as the model would receive it.
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Options says which gated server to call, and as whom.
type Options struct {
	GateURL  string // the gated MCP server, such as http://gate:8090/fakecrm/mcp
	TokenDir string // holds <runtime>.token for each Runtime
	Runtime  string
}

// modelView is the part of a tool result a model sees: _meta is for the
// client, not the model.
type modelView struct {
	Content           []mcp.Content `json:"content"`
	StructuredContent any           `json:"structuredContent,omitempty"`
	IsError           bool          `json:"isError"`
}

// Call calls the tool with the arguments and prints the result to out.
func Call(ctx context.Context, o Options, tool string, arguments map[string]any, out io.Writer) error {
	raw, err := os.ReadFile(filepath.Join(o.TokenDir, filepath.Base(o.Runtime)+".token")) //nolint:gosec // one file in the token directory
	if err != nil {
		return fmt.Errorf("no gate token for %s: %w", o.Runtime, err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "demo-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   o.GateURL,
		HTTPClient: &http.Client{Transport: bearer(strings.TrimSpace(string(raw)))},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		return err
	}
	defer func() { _ = session.Close() }()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: arguments})
	if err != nil {
		return err
	}
	printed, err := json.MarshalIndent(modelView{res.Content, res.StructuredContent, res.IsError}, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", printed)
	return err
}

// bearer presents the Runtime's gate token on every request.
type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

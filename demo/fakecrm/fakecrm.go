// Package fakecrm is the Compose demo's privileged tool: a CRM MCP server
// with its contacts in memory. Its MCP endpoint accepts only the credential
// the MCP Gate holds; a separate page shows anyone the contacts and every
// change, so they can see for themselves whether a write really ran.
package fakecrm

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Contact is one person in the CRM.
type Contact struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Phone string `json:"phone"`
}

// Change is one update the CRM made.
type Change struct {
	At      time.Time
	Contact string
	Field   string
	From    string
	To      string
}

// CRM is the fake CRM's state.
type CRM struct {
	credential string
	mu         sync.Mutex
	contacts   []Contact
	changes    []Change
}

// New returns a CRM with the demo's contacts, which accepts the credential.
func New(credential string) *CRM {
	return &CRM{credential: credential, contacts: []Contact{
		{ID: "c-1", Name: "Dana Whitfield", Email: "dana@example.com", Phone: "+1 555 0101"},
		{ID: "c-2", Name: "Priya Raman", Email: "priya@example.com", Phone: "+1 555 0102"},
		{ID: "c-3", Name: "Marcus Lee", Email: "marcus@example.com", Phone: "+1 555 0103"},
	}}
}

type (
	listIn  struct{}
	listOut struct {
		Contacts []Contact `json:"contacts"`
	}
	updateIn struct {
		ID    string `json:"id" jsonschema:"the contact's id, such as c-1"`
		Email string `json:"email,omitempty" jsonschema:"the new email address"`
		Phone string `json:"phone,omitempty" jsonschema:"the new phone number"`
	}
	updateOut struct {
		Contact Contact `json:"contact"`
	}
)

// MCP serves the CRM's tools at /mcp to callers presenting the credential.
func (c *CRM) MCP() http.Handler {
	server := mcp.NewServer(&mcp.Implementation{Name: "fakecrm", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "contacts.list",
		Description: "List every contact in the CRM.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(context.Context, *mcp.CallToolRequest, listIn) (*mcp.CallToolResult, listOut, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		return nil, listOut{Contacts: slices.Clone(c.contacts)}, nil
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "contacts.update",
		Description: "Change a contact's email address or phone number.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false), IdempotentHint: true},
	}, func(_ context.Context, _ *mcp.CallToolRequest, in updateIn) (*mcp.CallToolResult, updateOut, error) {
		return c.update(in)
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	mux := http.NewServeMux()
	mux.Handle("/mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !c.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	return mux
}

// update changes the contact's fields and logs each change.
func (c *CRM) update(in updateIn) (*mcp.CallToolResult, updateOut, error) {
	if in.Email == "" && in.Phone == "" {
		return nil, updateOut{}, errors.New("give an email or a phone number to change")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	i := slices.IndexFunc(c.contacts, func(ct Contact) bool { return ct.ID == in.ID })
	if i < 0 {
		return nil, updateOut{}, fmt.Errorf("no contact %q", in.ID)
	}
	ct := &c.contacts[i]
	now := time.Now()
	for _, f := range []struct {
		name  string
		field *string
		to    string
	}{{"email", &ct.Email, in.Email}, {"phone", &ct.Phone, in.Phone}} {
		if f.to != "" && f.to != *f.field {
			c.changes = append(c.changes, Change{At: now, Contact: ct.ID, Field: f.name, From: *f.field, To: f.to})
			*f.field = f.to
		}
	}
	return nil, updateOut{Contact: *ct}, nil
}

func (c *CRM) authorized(r *http.Request) bool {
	presented, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(presented), []byte(c.credential)) == 1
}

//go:embed page.html
var pageHTML string

var page = template.Must(template.New("page").Parse(pageHTML))

// Page shows the contacts and the change log.
func (c *CRM) Page() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		c.mu.Lock()
		data := struct {
			Contacts []Contact
			Changes  []Change
		}{slices.Clone(c.contacts), slices.Clone(c.changes)}
		c.mu.Unlock()
		slices.Reverse(data.Changes)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = page.Execute(w, data)
	})
}

// Serve serves the MCP endpoint and the page until ctx ends.
func Serve(ctx context.Context, mcpAddr, pageAddr, credentialFile string, logs io.Writer) error {
	raw, err := os.ReadFile(credentialFile) //nolint:gosec // the operator names the file
	if err != nil {
		return err
	}
	credential := strings.TrimSpace(string(raw))
	if credential == "" {
		return fmt.Errorf("%s is empty", credentialFile)
	}
	crm := New(credential)
	log := slog.New(slog.NewJSONHandler(logs, nil))
	servers := []*http.Server{
		{Addr: mcpAddr, Handler: crm.MCP(), ReadHeaderTimeout: 10 * time.Second},
		{Addr: pageAddr, Handler: crm.Page(), ReadHeaderTimeout: 10 * time.Second},
	}
	errs := make(chan error, len(servers))
	for _, s := range servers {
		ln, err := net.Listen("tcp", s.Addr)
		if err != nil {
			return err
		}
		log.Info("listening", "addr", ln.Addr().String())
		go func() { errs <- s.Serve(ln) }()
	}
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	return nil
}

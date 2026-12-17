package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// protocolVersion is the MCP version the gate's own session asks for.
const protocolVersion = "2025-06-18"

// How often the gate reads a server's tools again, and how soon after a
// failed or missing read it may try once more for an unknown tool.
const (
	catalogRefresh = 5 * time.Minute
	catalogRetry   = 30 * time.Second
)

// toolInfo is what a server says about one of its tools.
type toolInfo struct {
	Description string `json:"description"`
	Annotations *struct {
		ReadOnlyHint    *bool `json:"readOnlyHint"`
		DestructiveHint *bool `json:"destructiveHint"`
	} `json:"annotations"`
}

// permission is the level the server's annotations imply, filling in MCP's
// default for the hint left out. With neither hint the tool declares none,
// and open-approval counts it as destructive.
func (t toolInfo) permission() string {
	a := t.Annotations
	switch {
	case a == nil || (a.ReadOnlyHint == nil && a.DestructiveHint == nil):
		return ""
	case a.ReadOnlyHint != nil && *a.ReadOnlyHint:
		return "read"
	case a.DestructiveHint != nil && !*a.DestructiveHint:
		return "write"
	default:
		return "destructive"
	}
}

// mcpServer is one server behind the gate, with the tools it last listed.
type mcpServer struct {
	Server
	name    string
	catalog catalog
}

// newRequest is a request to the server with the gate's credential,
// carrying the MCP session headers found in session.
func (s *mcpServer) newRequest(ctx context.Context, method string, body []byte, session http.Header) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.URL, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	if s.Credential != "" {
		req.Header.Set("Authorization", "Bearer "+s.Credential)
	}
	for _, h := range sessionHeaders {
		if v := session.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	return req, nil
}

// catalog is the latest tools/list the gate read from one server itself.
type catalog struct {
	mu      sync.Mutex
	tools   map[string]toolInfo
	readAt  time.Time
	tried   time.Time
	reading sync.Mutex
}

// tool is what the server said about a tool, reading its list again if it
// is stale, or if the tool is missing and the last try isn't recent.
func (g *Gate) tool(ctx context.Context, server *mcpServer, tool string) (toolInfo, bool) {
	c := &server.catalog
	c.mu.Lock()
	info, ok := c.tools[tool]
	now := g.clock.Now()
	stale := now.Sub(c.readAt) >= catalogRefresh
	retry := !ok && now.Sub(c.tried) >= catalogRetry
	c.mu.Unlock()
	if !stale && !retry {
		return info, ok
	}
	g.refresh(ctx, server)
	c.mu.Lock()
	defer c.mu.Unlock()
	info, ok = c.tools[tool]
	return info, ok
}

// refresh reads the server's tools, one read at a time.
func (g *Gate) refresh(ctx context.Context, server *mcpServer) {
	c := &server.catalog
	c.reading.Lock()
	defer c.reading.Unlock()
	c.mu.Lock()
	fresh := g.clock.Now().Sub(c.tried) < time.Second
	c.mu.Unlock()
	if fresh {
		return // another call just read it
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tools, err := g.listTools(ctx, server)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tried = g.clock.Now()
	if err != nil {
		g.log.Warn("couldn't read the server's tools", "server", server.name, "error", err.Error())
		return
	}
	c.tools, c.readAt = tools, c.tried
}

// listTools opens its own MCP session with the server and reads every page of tools/list.
func (g *Gate) listTools(ctx context.Context, server *mcpServer) (map[string]toolInfo, error) {
	s := &mcpSession{gate: g, server: server}
	var init struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := s.request(ctx, "initialize", map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "open-approval-gate", "version": "1"},
	}, &init); err != nil {
		return nil, err
	}
	s.version = init.ProtocolVersion
	defer s.end()
	if err := s.notify(ctx, "notifications/initialized"); err != nil {
		return nil, err
	}
	tools := map[string]toolInfo{}
	cursor := ""
	for page := 0; page < 100; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		var list struct {
			Tools []struct {
				Name string `json:"name"`
				toolInfo
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := s.request(ctx, "tools/list", params, &list); err != nil {
			return nil, err
		}
		for _, t := range list.Tools {
			tools[t.Name] = t.toolInfo
		}
		if list.NextCursor == "" {
			return tools, nil
		}
		cursor = list.NextCursor
	}
	return nil, errors.New("tools/list didn't end within 100 pages")
}

// mcpSession is the gate's own session with a server.
type mcpSession struct {
	gate    *Gate
	server  *mcpServer
	id      string
	version string
	next    int
}

func (s *mcpSession) request(ctx context.Context, method string, params any, result any) error {
	s.next++
	res, err := s.post(ctx, map[string]any{"jsonrpc": "2.0", "id": s.next, "method": method, "params": params})
	if err != nil {
		return err
	}
	defer res.Body.Close() //nolint:errcheck // a response body
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: answered %d", method, res.StatusCode)
	}
	if id := res.Header.Get("Mcp-Session-Id"); id != "" {
		s.id = id
	}
	id, _ := json.Marshal(s.next)
	body, err := readReply(res, id, io.Discard)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if body == nil {
		return fmt.Errorf("%s: no answer", method)
	}
	var msg struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &msg); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if msg.Error != nil {
		return fmt.Errorf("%s: %s", method, msg.Error.Message)
	}
	return json.Unmarshal(msg.Result, result)
}

func (s *mcpSession) notify(ctx context.Context, method string) error {
	res, err := s.post(ctx, map[string]any{"jsonrpc": "2.0", "method": method})
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("%s: answered %d", method, res.StatusCode)
	}
	return nil
}

// end closes the session at the server; a failure only leaves it to expire.
func (s *mcpSession) end() {
	if s.id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := s.newRequest(ctx, http.MethodDelete, nil)
	if err != nil {
		return
	}
	if res, err := s.gate.upstream.Do(req); err == nil {
		_ = res.Body.Close()
	}
}

func (s *mcpSession) post(ctx context.Context, msg any) (*http.Response, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	req, err := s.newRequest(ctx, http.MethodPost, body)
	if err != nil {
		return nil, err
	}
	return s.gate.upstream.Do(req)
}

func (s *mcpSession) newRequest(ctx context.Context, method string, body []byte) (*http.Request, error) {
	session := http.Header{}
	if s.id != "" {
		session.Set("Mcp-Session-Id", s.id)
	}
	if s.version != "" {
		session.Set("Mcp-Protocol-Version", s.version)
	}
	return s.server.newRequest(ctx, method, body, session)
}

// KeepCatalogs reads each server's tools at once, then every 5 minutes
// until ctx ends, so calls seldom wait for a read.
func (g *Gate) KeepCatalogs(ctx context.Context) {
	tick := time.NewTicker(catalogRefresh)
	defer tick.Stop()
	for {
		var wg sync.WaitGroup
		for _, server := range g.servers {
			wg.Go(func() { g.refresh(ctx, server) })
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

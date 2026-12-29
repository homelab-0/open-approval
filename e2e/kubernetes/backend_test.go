package acceptance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// The chat backend only receives restricted Connector credentials. The
// browser can name an assistant, never a service, connection or token.
type route struct{ Endpoint, Token, Connection string }

func (r route) call(ctx context.Context, contact string) (*http.Response, error) {
	body, _ := json.Marshal(map[string]any{"input": map[string]string{"id": contact}})
	req, err := http.NewRequestWithContext(ctx, "POST", r.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.Token)
	req.Header.Set("x-oo-connector-app-id", r.Connection)
	return client.Do(req)
}

func backend(t *testing.T, secret string, routes map[string]map[string]route) http.Handler {
	var sessions sync.Map
	mux := chatLogin(t, secret, func(w http.ResponseWriter, claims *oidc.IDToken) {
		id := rand.Text()
		sessions.Store(id, claims.Subject)
		http.SetCookie(w, &http.Cookie{Name: "session", Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	})
	mux.HandleFunc("POST /call", func(w http.ResponseWriter, r *http.Request) {
		session, err := r.Cookie("session")
		if err != nil {
			w.WriteHeader(401)
			return
		}
		sub, ok := sessions.Load(session.Value)
		if !ok {
			w.WriteHeader(401)
			return
		}
		target, ok := routes[sub.(string)][r.FormValue("assistant")]
		if !ok || len(r.Form) != 2 || r.FormValue("contact") == "" {
			w.WriteHeader(403)
			return
		}
		res, err := target.call(r.Context(), r.FormValue("contact"))
		if err != nil {
			t.Logf("Connector dispatch failed (%T)", err)
			w.WriteHeader(502)
			return
		}
		defer res.Body.Close()
		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
	})
	return mux
}

// Register one distinct custom MCP service per credential with the real
// upstream admin API. Never print responses containing connection secrets.
func register(t *testing.T, base, admin, name, token, gate string) route {
	t.Helper()
	return registerTool(t, base, admin, name, token, gate, "contacts.update")
}

func registerTool(t *testing.T, base, admin, name, token, gate, tool string) route {
	t.Helper()
	return registerAt(t, base, admin, name, token, "http://"+gate+":8090/fakecrm/mcp", tool)
}
func registerAt(t *testing.T, base, admin, name, token, endpoint, tool string) route {
	t.Helper()
	service := "crm_" + strings.ReplaceAll(name, "-", "_")
	action := service + "." + tool
	send := func(method, path string, payload any) map[string]any {
		body, err := json.Marshal(payload)
		check(t, err)
		req, err := http.NewRequest(method, base+"/api/"+path, bytes.NewReader(body))
		check(t, err)
		req.Header.Set("Authorization", "Bearer "+admin)
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		check(t, err)
		defer res.Body.Close()
		if res.StatusCode/100 != 2 && strings.HasSuffix(path, "/sync") {
			return nil
		}
		if res.StatusCode/100 != 2 {
			t.Fatalf("connector %s: HTTP %d", path, res.StatusCode)
		}
		var data map[string]any
		check(t, json.NewDecoder(res.Body).Decode(&data))
		return data
	}
	send("POST", "custom-mcp", map[string]any{"service": service, "displayName": service,
		"endpoint": endpoint, "transport": "streamable_http",
		"auth": map[string]any{"type": "headers", "headers": []map[string]string{{"name": "Authorization", "prefix": "Bearer "}}}})
	connection := send("PUT", "connections/"+service, map[string]any{"authType": "custom_credential", "connectionName": "default", "values": map[string]string{"Authorization": token}})
	id, _ := connection["id"].(string)
	if id == "" {
		t.Fatal("missing connection ID")
	}
	// Connector may save the connection while the new Service has no
	// routable endpoint yet. Retry discovery only, never the write.
	for attempt := 0; ; attempt++ {
		result := send("POST", "custom-mcp/"+service+"/sync", map[string]string{"connectionId": id})
		actions, _ := result["actions"].([]any)
		found := false
		for _, entry := range actions {
			if a, ok := entry.(map[string]any); ok && a["id"] == action {
				found = true
			}
		}
		if found {
			break
		}
		if attempt == 12 {
			t.Fatalf("tool discovery failed for %s", service)
		}
		time.Sleep(time.Second)
	}
	auth := send("POST", "runtime-tokens", map[string]any{"name": service, "allowedActions": []string{action}, "blockedActions": []string{}, "allowedConnections": []string{id}, "allowedProxies": []string{}, "allowedTriggers": []string{}})
	bearer, _ := auth["token"].(string)
	if bearer == "" {
		t.Fatal("missing persistent token")
	}
	return route{base + "/v1/actions/" + action, bearer, id}
}

func chatLogin(t *testing.T, secret string, verified func(http.ResponseWriter, *oidc.IDToken)) *http.ServeMux {
	ctx := oidc.ClientContext(t.Context(), &http.Client{Transport: transport, Timeout: 10 * time.Second})
	provider, err := oidc.NewProvider(ctx, "https://dex:5556")
	check(t, err)
	config := oauth2.Config{ClientID: "chat", ClientSecret: secret, Endpoint: provider.Endpoint(),
		RedirectURL: "https://chat.test/callback", Scopes: []string{oidc.ScopeOpenID}}
	verifier := provider.Verifier(&oidc.Config{ClientID: config.ClientID})
	var logins sync.Map
	mux := http.NewServeMux()
	cookie := func(w http.ResponseWriter, name, value string) {
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	}
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		state, pkce := rand.Text(), oauth2.GenerateVerifier()
		logins.Store(state, pkce)
		cookie(w, "state", state)
		http.Redirect(w, r, config.AuthCodeURL(state, oauth2.S256ChallengeOption(pkce), oidc.Nonce(state)), 302)
	})
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		state, err := r.Cookie("state")
		if err != nil || state.Value != r.FormValue("state") {
			w.WriteHeader(403)
			return
		}
		code, ok := logins.LoadAndDelete(state.Value)
		if !ok {
			w.WriteHeader(403)
			return
		}
		tok, err := config.Exchange(ctx, r.FormValue("code"), oauth2.VerifierOption(code.(string)))
		if err != nil {
			w.WriteHeader(401)
			return
		}
		raw, _ := tok.Extra("id_token").(string)
		claims, err := verifier.Verify(ctx, raw)
		if err != nil || claims.Nonce != state.Value || claims.Subject == "" || len(claims.Audience) != 1 || claims.Audience[0] != config.ClientID {
			w.WriteHeader(401)
			return
		}
		verified(w, claims)
	})
	return mux
}

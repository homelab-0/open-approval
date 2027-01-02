// The test Runtime speaks SPIFFE directly. A probe has one fixed synthetic
// read, no redirects or retries, and no way to export a certificate or key.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const gateID = "spiffe://example.org/ns/approvals/sa/oa-approval-protected-gate"
const gateService = "oa-approval-protected-gate.approvals:8443"

func require(ok bool, why string) {
	if !ok {
		fmt.Fprintln(os.Stderr, why)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) == 1 {
		for {
			time.Sleep(time.Hour)
		}
	}
	mode := os.Args[1]
	if mode == "pool" {
		pooledHealth()
		return
	}
	noIdentity := mode == "unregistered" || mode == "copied"
	if mode == "network" {
		for _, target := range os.Args[2:] {
			conn, err := net.DialTimeout("tcp", target, 1800*time.Millisecond)
			if err == nil {
				conn.Close()
				fmt.Println("connected")
				continue
			}
			var dns *net.DNSError
			require(os.IsTimeout(err) && !errors.As(err, &dns), "inconclusive connectivity")
			fmt.Println("blocked")
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	x, err := workloadapi.FetchX509Context(ctx)
	var config *tls.Config
	var expires time.Time
	peer := tlsconfig.AuthorizeID(spiffeid.RequireFromString(gateID))
	if mode == "unissued" || noIdentity {
		require(status.Code(err) == codes.PermissionDenied, "expected explicit Workload API denial")
		if mode == "unissued" {
			fmt.Println("denied")
			return
		}
		// A pod with no SVID still verifies the test server's public root.
		bundle, err := x509bundle.Load(spiffeid.RequireTrustDomainFromString("example.org"), "/public/ca.pem")
		require(err == nil, "missing public trust root")
		config = tlsconfig.TLSClientConfig(bundle, peer)
	} else {
		require(err == nil && len(x.SVIDs) == 1, "expected one workload identity")
		leaf := x.SVIDs[0]
		id, _, err := x509svid.Verify(leaf.Certificates, x.Bundles)
		require(err == nil && id.String() == "spiffe://example.org/ns/agents/sa/"+os.Getenv("ACCOUNT"), "unexpected client identity")
		expires = leaf.Certificates[0].NotAfter
		if mode == "expiry" {
			fmt.Println(expires.Unix())
			return
		}
		config = tlsconfig.MTLSClientConfig(leaf, x.Bundles, peer)
	}
	config.MinVersion = tls.VersionTLS13
	addr := gateService
	if len(os.Args) > 3 {
		addr = net.JoinHostPort(os.Args[3], "8443")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 6 * time.Second}, "tcp", addr, config)
	require(err == nil, "Gate identity handshake failed")
	defer conn.Close()
	reader := bufio.NewReader(conn)
	send := func(method, path, body string) (int, string) {
		require(conn.SetDeadline(time.Now().Add(12*time.Second)) == nil, "deadline")
		r, err := http.NewRequest(method, "https://"+gateService+path, strings.NewReader(body))
		require(err == nil, "request construction")
		if method == "POST" {
			r.Header.Set("Content-Type", "application/json")
		}
		if mode == "mixed" || mode == "copied" {
			// Only a disposable fixture credential, never a production secret.
			token := os.Getenv("FIXTURE_BEARER")
			require(token != "", "missing synthetic negative control")
			r.Header.Set("Authorization", "Bearer "+token)
		}
		err = r.Write(conn)
		if err != nil && mode != "wrong" && !noIdentity {
			require(false, "request write failed")
		}
		res, err := http.ReadResponse(reader, r)
		if mode == "wrong" || noIdentity {
			reason := "remote error: tls: bad certificate"
			if noIdentity {
				reason = "remote error: tls: certificate required"
			}
			require(err != nil && err.Error() == reason, "expected explicit client certificate rejection")
			fmt.Println("tls-denied")
			os.Exit(0)
		}
		require(err == nil, "missing HTTP response")
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require(err == nil, "incomplete HTTP response")
		for _, values := range res.Header {
			for _, value := range values {
				require(!sensitive(value), "unexpected response header")
			}
		}
		return res.StatusCode, string(raw)
	}
	if mode == "health" || mode == "hold" {
		code, body := send("GET", "/healthz", "")
		require(code == 204 && body == "", "expected healthy authenticated Gate")
		if mode == "health" {
			fmt.Println("healthy")
			return
		}
		require(time.Until(expires) > 10*time.Second && time.Until(expires) < 110*time.Second, "need short-lived client proof")
		fmt.Println("held", expires.Unix())
		// This very same connection must refuse the expired peer. A dropped
		// socket, new connection or unavailable provider is not a passing result.
		time.Sleep(time.Until(expires) + time.Second)
	}
	endpoint := "/fakecrm/mcp"
	if mode == "fallback" {
		endpoint = "/fallback/mcp"
	}
	tool := "contacts.read"
	contact := "42"
	if mode == "narrowed" {
		// A different Invocation cannot be blocked by the unsettled write.
		contact = "43"
	}
	if mode == "write" || mode == "narrowed" {
		tool = "contacts.update"
	}
	if mode == "builtin" {
		tool = "builtin.contacts.read"
	}
	msg := fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"tools/call","params":{"name":%q,"arguments":{"id":%q}}}`, os.Args[2], tool, contact)
	code, body := send("POST", endpoint, msg)
	if mode == "transport" {
		require(code == 503 && body == "protected operations unavailable\n", "expected transport-only listener")
		fmt.Println("disabled")
		return
	}
	if mode == "outage" {
		require(code == 503 && body == "authorization unavailable\n", "missing explicit service outage")
		fmt.Println("unavailable")
		return
	}
	if mode == "write" && code == 502 {
		require(body == "provider unavailable\n", "unexpected provider response")
		fmt.Println("unknown")
		return
	}
	if mode == "hold" || mode == "mixed" || mode == "fallback" {
		want := "workload authentication required\n"
		if mode == "fallback" {
			want = "protected route unavailable\n"
		}
		require(code == 403 && body == want, "unexpected transport refusal")
		fmt.Println("refused")
		return
	}
	var rpc struct {
		ID      string
		JSONRPC string
		Result  struct {
			Error   bool                                  `json:"isError"`
			Meta    map[string]struct{ Code, URL string } `json:"_meta"`
			Content []struct{ Type, Text string }
		}
	}
	require(code == 200 && json.Unmarshal([]byte(body), &rpc) == nil && rpc.ID == os.Args[2] && rpc.JSONRPC == "2.0", "invalid RPC response")
	result := rpc.Result
	require(len(result.Content) == 1 && result.Content[0].Type == "text", "missing tool response")
	meta := result.Meta["open-approval/refusal"]
	switch {
	case result.Error && mode == "write" && meta.Code == "outcome_unsettled":
		require(strings.Contains(result.Content[0].Text, "may already have run") &&
			strings.Contains(result.Content[0].Text, "Don't retry"), "unsettled write missing warning")
		fmt.Println("unsettled")
	case result.Error && meta.Code == "not_permitted":
		// Check the complete error object, including any extra metadata or
		// fields that might disclose the existing Request or provider result.
		want := fmt.Sprintf(`{"id":%q,"jsonrpc":"2.0","result":{"_meta":{"open-approval/refusal":{"code":"not_permitted"}},"content":[{"text":"This call is not allowed. Don't retry it.","type":"text"}],"isError":true}}`, rpc.ID)
		require(strings.TrimSpace(body) == want, "refusal exposed unexpected fields")
		fmt.Println("refused")
	case result.Error && meta.Code == "approval_observed":
		require(!sensitive(body) && meta.URL == "" && result.Content[0].Text == "Approved. Submit the call with a new request ID.", "unexpected approval status")
		fmt.Println("observed")
	case result.Error && meta.Code == "approval_pending":
		require(strings.HasPrefix(meta.URL, "https://inbox.test/requests/") && !strings.Contains(body, "synthetic-contact"), "bad pending response")
		fmt.Println(strings.TrimPrefix(meta.URL, "https://inbox.test"))
	case !result.Error && tool == "contacts.update" && result.Content[0].Text == "recorded":
		fmt.Println("written")
	case !result.Error && tool == "contacts.read" && result.Content[0].Text == "synthetic-contact-42":
		fmt.Println("executed")
	default:
		require(false, "unexpected tool response")
	}
}

func sensitive(s string) bool {
	return strings.Contains(s, "/requests/") || strings.Contains(s, "request_id") || strings.Contains(s, "authorization_id") || strings.Contains(s, "synthetic-contact")
}

// Observe the certificates actually presented by one pool during review.
// Reading newer SVIDs from the socket alone cannot prove reconnection.
func pooledHealth() {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	source, err := workloadapi.NewX509Source(ctx)
	require(err == nil, "missing rotation source")
	defer source.Close()
	cfg := tlsconfig.MTLSClientConfig(source, source, tlsconfig.AuthorizeID(spiffeid.RequireFromString(gateID)))
	cfg.MinVersion = tls.VersionTLS13
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: cfg, MaxConnsPerHost: 1},
		Timeout:       12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	var first, last time.Time
	var renewals, closes int
	var reused atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if info.Reused {
			reused.Store(true)
		}
	}}
	ctx = httptrace.WithClientTrace(ctx, trace)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+gateService+"/healthz", nil)
		require(err == nil, "pool request")
		res, err := client.Do(req)
		require(err == nil, "pooled health exchange failed")
		n, err := io.Copy(io.Discard, res.Body)
		res.Body.Close()
		require(err == nil && n == 0 && res.StatusCode == 204, "pooled client lost access during renewal")
		require(res.TLS != nil && !res.TLS.DidResume && len(res.TLS.LocalCertificate) > 0, "missing client certificate")
		cert, err := x509.ParseCertificate(res.TLS.LocalCertificate[0])
		require(err == nil && time.Now().Before(cert.NotAfter), "invalid client certificate")
		id, err := x509svid.IDFromCert(cert)
		require(err == nil && id.String() == "spiffe://example.org/ns/agents/sa/research", "wrong pool identity")
		if last.IsZero() {
			first = cert.NotAfter
		} else if cert.NotAfter.After(last) {
			renewals++
		}
		require(!cert.NotAfter.Before(last), "pooled client regressed to an older certificate")
		last = cert.NotAfter
		if res.Close {
			closes++
		}
		if renewals >= 2 && closes >= 2 && reused.Load() && time.Now().After(first) {
			fmt.Println("renewed-twice")
			return
		}
		time.Sleep(2 * time.Second)
	}
}

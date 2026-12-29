package acceptance

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const inbox = "https://inbox.test"
const chat = "https://chat.test"

// Policy changes leave the forwarded connection idle across Connector's
// keep-alive timeout. Start a fresh connection for each non-replayable POST.
var client = &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
var transport = &fixtureTransport{}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("fixture failed (%T)", err)
	}
}
func file(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join(os.Getenv("WORK"), name))
	check(t, err)
	return b
}
func cluster(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "python3", append([]string{"cluster.py"}, args...)...)
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		t.Fatalf("cluster action %s failed", args[0])
	}
	return strings.TrimSpace(string(data))
}
func forward(t *testing.T, resource, port string) string {
	cmd := exec.CommandContext(t.Context(), "kubectl", "-n", "approvals", "port-forward", "--address", "127.0.0.1", resource, ":"+port)
	pipe, err := cmd.StdoutPipe()
	check(t, err)
	check(t, cmd.Start())
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	scan := bufio.NewScanner(pipe)
	if !scan.Scan() {
		t.Fatalf("port forward failed for %s", resource)
	}
	var assigned int
	_, err = fmt.Sscanf(scan.Text(), "Forwarding from 127.0.0.1:%d", &assigned)
	check(t, err)
	go io.Copy(io.Discard, pipe)
	return fmt.Sprintf("127.0.0.1:%d", assigned)
}

// The browser retains secure cookies for the public origins. The inbox
// listener is reached through the Kubernetes API's encrypted port forward.
type fixtureTransport struct {
	dex, inbox string
	tls        *http.Transport
	chat       http.Handler
}

func (f *fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	switch r.URL.Host {
	case "chat.test":
		w := httptest.NewRecorder()
		f.chat.ServeHTTP(w, r)
		res := w.Result()
		res.Request = req
		return res, nil
	case "inbox.test":
		r.URL.Scheme = "http"
		r.URL.Host = f.inbox
		res, err := http.DefaultTransport.RoundTrip(r)
		if res != nil {
			res.Request = req
		}
		return res, err
	case "dex:5556":
		r.URL.Host = f.dex
		res, err := f.tls.RoundTrip(r)
		if res != nil {
			res.Request = req
		}
		return res, err
	default:
		return nil, fmt.Errorf("unexpected redirect")
	}
}
func setup(t *testing.T) (map[string]string, string) {
	var keys map[string]string
	check(t, json.Unmarshal(file(t, "keys"), &keys))
	setupBrowser(t)
	return keys, "http://" + forward(t, "pod/connector", "3000")
}

func setupBrowser(t *testing.T) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(file(t, "ca.crt")) {
		t.Fatal("missing CA")
	}
	transport.tls = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "dex"}}
	transport.dex = forward(t, "pod/dex", "5556")
	transport.inbox = forward(t, "deployment/oa-approval", "8080")
}

type browser struct {
	t *testing.T
	c *http.Client
}

func (b browser) request(path string, form url.Values, status int) string {
	b.t.Helper()
	var r *http.Request
	var err error
	if form == nil {
		r, err = http.NewRequest("GET", path, nil)
	} else {
		r, err = http.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", r.URL.Scheme+"://"+r.URL.Host)
	}
	check(b.t, err)
	res, err := b.c.Do(r)
	check(b.t, err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	check(b.t, err)
	if res.StatusCode != status {
		b.t.Fatalf("%s %s got HTTP %d, want %d", r.Method, r.URL.Path, res.StatusCode, status)
	}
	if res.Request.URL.Host == "dex:5556" {
		return res.Request.URL.String()
	}
	return string(body)
}
func login(t *testing.T, origin, name string) browser {
	jar, err := cookiejar.New(nil)
	check(t, err)
	b := browser{t, &http.Client{Jar: jar, Transport: transport, Timeout: 45 * time.Second}}
	path := b.request(origin+"/login", nil, 200)
	if !strings.HasPrefix(path, "https://dex:5556/") {
		t.Fatal("no Dex login")
	}
	b.request(path, url.Values{"login": {name + "@example.org"}, "password": {"demo"}}, 200)
	return b
}
func (b browser) call(assistant, contact string, status int) string {
	b.t.Helper()
	return b.request(chat+"/call", url.Values{"assistant": {assistant}, "contact": {contact}}, status)
}
func (b browser) decide(path, verdict string, status int) {
	b.t.Helper()
	b.request(inbox+path+"/decision", url.Values{"shape": {"exact"}, "verdict": {verdict}}, status)
}

var requestPath = regexp.MustCompile(`/requests/[0-9a-f-]{36}`)

func pending(t *testing.T, message string) string {
	t.Helper()
	path := requestPath.FindString(message)
	if path == "" || !strings.Contains(message, "Approval for this call was requested") {
		t.Fatal("expected pending Approval Request")
	}
	return path
}

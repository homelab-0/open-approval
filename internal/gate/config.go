package gate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The configuration file as written. Unknown keys are refused.
type (
	file struct {
		Service  serviceFile            `yaml:"service"`
		Servers  map[string]serverFile  `yaml:"servers"`
		Runtimes map[string]runtimeFile `yaml:"runtimes"`
	}
	serviceFile struct {
		URL       string `yaml:"url"`
		TokenFile string `yaml:"token_file"`
		Wait      *int   `yaml:"wait"`
	}
	serverFile struct {
		URL            string              `yaml:"url"`
		CredentialFile string              `yaml:"credential_file"`
		Account        string              `yaml:"account"`
		Tools          map[string]toolFile `yaml:"tools"`
	}
	toolFile struct {
		Permission string   `yaml:"permission"`
		Preview    []string `yaml:"preview"`
	}
	runtimeFile struct {
		TokenSHA256           []string  `yaml:"token_sha256"`
		AuthorizationContract yaml.Node `yaml:"authorization_contract"`
	}
)

// defaultWait is how many seconds an Authorization long-polls when the
// configuration doesn't say.
const defaultWait = 20

var (
	serverName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	runtimeID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	tokenHash  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// yamlValue is a value quoted in a YAML error, which could be a secret.
	yamlValue = regexp.MustCompile("`.*`")
)

// Load reads the gate's configuration file and the secret files it names.
// Relative paths in it are relative to the file. Every problem found is
// returned, so the gate never starts half-configured.
func Load(path string) (Config, error) {
	var f file
	if err := decodeFile(path, &f); err != nil {
		return Config{}, err
	}
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	secret := readSecret(path, fail)
	cfg := Config{Service: Service{URL: f.Service.URL, Wait: defaultWait}, Runtimes: map[string]Runtime{}}
	if !isHTTPURL(f.Service.URL) {
		fail("service.url must be an http or https URL")
	}
	if f.Service.TokenFile == "" {
		fail("service.token_file is required")
	} else {
		cfg.Service.Token = secret("service.token_file", f.Service.TokenFile)
	}
	if f.Service.Wait != nil {
		cfg.Service.Wait = *f.Service.Wait
		if cfg.Service.Wait < 0 || cfg.Service.Wait > 50 {
			fail("service.wait must be from 0 to 50 seconds")
		}
	}

	cfg.Servers = loadServers(f.Servers, fail, secret)
	if len(f.Runtimes) == 0 {
		fail("the configuration needs at least one runtime")
	}
	owner := map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(f.Runtimes)) {
		hashes := f.Runtimes[id].TokenSHA256
		key := "runtimes." + id
		if !runtimeID.MatchString(id) {
			key = fmt.Sprintf("runtimes.%q", id)
			fail("%s: not a Runtime id", key)
		}
		if len(hashes) < 1 || len(hashes) > 2 {
			fail("%s.token_sha256 needs one hash, or two while rotating", key)
		}
		for _, h := range hashes {
			if !tokenHash.MatchString(h) {
				fail("%s.token_sha256: each is the lowercase hex SHA-256 of a gate token", key)
				continue
			}
			if other, taken := owner[h]; taken {
				fail("%s.token_sha256: a hash is already %s's; each Runtime needs its own gate token", key, other)
			}
			owner[h] = id
		}
		contract := f.Runtimes[id].AuthorizationContract
		rt := Runtime{TokenSHA256: hashes, AuthorizationContract: contract.Value}
		if !rt.validContract() || contract.Kind != 0 && (contract.ShortTag() != "!!str" || contract.Value == "") {
			fail("%s.authorization_contract is unsupported", key)
		}
		cfg.Runtimes[id] = rt
	}
	if err := errors.Join(errs...); err != nil {
		return Config{}, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return cfg, nil
}

func isHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func decodeFile(path string, dst any) error {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the configuration file
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%s: %s", filepath.Base(path), yamlValue.ReplaceAllString(err.Error(), "a value"))
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: the configuration must be exactly one YAML document", filepath.Base(path))
	}

	return nil
}

func readSecret(path string, fail func(string, ...any)) func(string, string) string {
	dir := filepath.Dir(path)

	return func(key, name string) string {
		if !filepath.IsAbs(name) {
			name = filepath.Join(dir, name)
		}
		b, err := os.ReadFile(name) //nolint:gosec // the operator names the secret file
		if err != nil {
			fail("%s: %v", key, err)
			return ""
		}
		v := strings.TrimSpace(string(b))
		if v == "" {
			fail("%s names an empty file", key)
		}
		return v
	}

}

func loadServers(in map[string]serverFile, fail func(string, ...any), secret func(string, string) string) map[string]Server {
	out := map[string]Server{}
	if len(in) == 0 {
		fail("the configuration needs at least one server")
	}
	for _, name := range slices.Sorted(maps.Keys(in)) {
		s := in[name]
		key := "servers." + name
		if !serverName.MatchString(name) {
			key = fmt.Sprintf("servers.%q", name)
			fail("%s: a server name is 1 to 64 letters, digits, '-' or '_'", key)
		}
		server := Server{URL: s.URL, Account: s.Account, Tools: map[string]Tool{}}
		if !isHTTPURL(s.URL) {
			fail("%s.url must be an http or https URL", key)
		}
		// The gate enforces approval only for a server that needs a
		// credential only the gate holds.
		if s.CredentialFile == "" {
			fail("%s.credential_file is required", key)
		} else {
			server.Credential = secret(key+".credential_file", s.CredentialFile)
		}
		if s.Account == "" {
			fail("%s.account is required: it names the account behind the credential", key)
		}
		for _, tool := range slices.Sorted(maps.Keys(s.Tools)) {
			t := s.Tools[tool]
			tkey := key + ".tools." + tool
			if !actionID.MatchString(name + "." + tool) {
				fail("%s: a tool name is letters, digits, '-', '_' and '.'", tkey)
			}
			switch t.Permission {
			case "", "read", "write", "destructive":
			default:
				fail("%s.permission must be read, write or destructive", tkey)
			}
			for _, p := range t.Preview {
				if !strings.HasPrefix(p, "/") {
					fail("%s.preview: %q is not a JSON Pointer; it starts with /", tkey, p)
				}
			}
			server.Tools[tool] = Tool(t)
		}
		out[name] = server
	}

	return out
}

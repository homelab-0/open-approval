//go:build capacity

package capacity

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/policy"
	"github.com/homelab-0/open-approval/internal/token"
)

var levels = map[string]string{"lookup": "read", "edit": "write", "review": "read", "unlisted": "read", "blocked": "read", "repeat": "read"}

func actions() []string {
	return []string{"crm.lookup", "crm.edit", "crm.review", "crm.unlisted", "crm.blocked", "crm.repeat"}
}

func credentials(integration string, mixed bool) []string {
	if integration == "other" {
		return []string{"remote"}
	}
	if mixed {
		return []string{"robot", "assistant"}
	}
	return []string{"robot"}
}

type doc = map[string]any

func (l *lab) loadPolicy(t *testing.T, mixed bool) {
	ctx := t.Context()
	dir := t.TempDir()
	opts := policy.LiveOptions{DeploymentIssuer: issuer, Clock: realClock, Pool: l.db, SessionIdle: time.Hour, Dir: dir, Log: logger}
	tenants := []string{"example"}
	if mixed {
		tenants = append(tenants, "second")
	}
	for revision := 1; revision <= 2; revision++ {
		for _, tenant := range tenants {
			i := "gate"
			if tenant == "second" {
				i = "other"
			}
			people := doc{"jo": doc{"subject": "jo-subject"}, "sam": doc{"subject": "sam-subject"}, "pat": doc{"subject": "pat-subject"}}
			admin := "jo"
			if i == "other" {
				people = doc{"lee": doc{"subject": "lee-subject"}}
				admin = "lee"
			}
			integrations := doc{i: doc{"token_sha256": []string{token.SHA256(l.secrets[i])}}}
			robots := doc{}
			for _, name := range credentials(i, mixed) {
				robots[name] = doc{"type": "automation", "credential_ids": []string{token.CredentialID(token.SHA256(l.secrets[name]))}}
			}
			runtimes := doc{i: robots}
			if i == "gate" {
				integrations["tools"] = doc{"gate_spiffe_id": gateID}
				tools := doc{}
				runtimes["tools"] = tools
				for _, name := range []string{"desk", "sam", "pat"} {
					binding := doc{"spiffe_id": uri + name, "binding_id": name + "-id", "assignment_revision": 1, "route": "crm", "account": "sample", "actions": actions(), "ceiling": "write"}
					rt := doc{"type": "automation", "workload": binding}
					if name != "desk" {
						rt["type"], rt["person"] = "personal", name
						binding["gateway_spiffe_id"], binding["gateway_route"] = gateway, name
						binding["interactive"] = doc{"authority": authority, "issuer": "https://chat.example.org", "client_id": "assistant", "subject": name + "-chat"}
					}
					tools[name] = rt
				}
			}
			rules := []doc{{"match": doc{"action": "crm.blocked"}, "effect": "deny"}}
			if revision == 1 {
				rules = append(rules, doc{"match": doc{"connection": "crm"}, "requirements": [][]string{{admin}}})
			} else {
				for _, name := range append(credentials(i, mixed), "desk", "sam", "pat") {
					integration := i
					if name == "desk" || name == "sam" || name == "pat" {
						if i == "other" {
							continue
						}
						integration = "tools"
					}
					base := func() doc { return doc{"integration": integration, "runtime": name, "connection": "crm"} }
					for _, tool := range []string{"lookup", "edit", "review", "blocked"} {
						m := base()
						m["action"], m["permission"] = "crm."+tool, levels[tool]
						rules = append(rules, doc{"id": name + "-" + tool, "match": m, "approval": "none"})
					}
					rules = append(rules, doc{"id": name + "-fallback", "match": base(), "approval": "review_unlisted", "requirements": [][]string{{admin}}})
				}
				rules = append(rules, doc{"match": doc{"action": []string{"crm.review", "crm.repeat"}}, "requirements": [][]string{{admin}}})
			}
			raw, err := json.Marshal(doc{"tenant": tenant, "people": people, "runtime_revision": revision, "integrations": integrations, "admins": []string{admin}, "runtimes": runtimes, "rules": rules})
			check(t, err)
			check(t, os.WriteFile(filepath.Join(dir, tenant+".yaml"), raw, 0600))
		}
		set, err := load(dir, issuer, &opts)
		check(t, err)
		l.live, err = policy.NewLive(ctx, set, opts)
		check(t, err)
		l.tenant, _ = l.live.Current().Tenant("example")
		if baseline {
			break
		}
		if revision == 1 {
			for _, name := range []string{"desk", "sam", "pat"} {
				enroll(t, l, "example", "tools", name)
			}
			for _, name := range credentials("gate", mixed) {
				enroll(t, l, "example", "gate", name)
			}
			if mixed {
				enroll(t, l, "second", "other", "remote")
			}
		}
	}
}

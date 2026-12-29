package shared_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	sa "github.com/homelab-0/open-approval/sessionauthority"
	"github.com/homelab-0/open-approval/shared"
)

func TestPrepare(t *testing.T) {
	const prefix = "spiffe://example.org/ns/tools/sa/"
	s := sa.Session{ID: uuid.New(), Issuer: "https://login.example.org", Subject: "alice", ClientID: "chat", Expires: time.Now().Add(time.Minute)}
	i := sa.Intent{Tenant: "lab", Integration: "tools", Origin: prefix + "caller", Gate: prefix + "gate", Gateway: prefix + "connector", GatewayRoute: "one.route", Audience: prefix + "approval",
		Binding: "one", Revision: 1, Delegation: uuid.NewString(), Key: uuid.NewString(), Operation: "authorizations",
		Invocation: sa.Invocation{Runtime: "one", Action: "crm.lookup", Connection: "crm", Account: "sample", Permission: "read"}, EffectivePermission: "read"}
	for _, args := range []string{`{"oa_ref":null}`, `{"OA_REF":"x"}`, `{"oa\u005fref":"x"}`, `{"id":1,"id":1}`, `{"n":9007199254740993}`, `{}{}`, `[]`, `null`} {
		if _, err := shared.Prepare(s, i, json.RawMessage(args)); err == nil {
			t.Error("accepted ambiguous or reserved input", args)
		}
	}
	args := json.RawMessage(`{"id":"42"}`)
	one, err := shared.Prepare(s, i, args)
	if err != nil {
		t.Fatal(err)
	}
	two, err := shared.Prepare(s, i, args)
	if err != nil || one.Attempt().ID == two.Attempt().ID || one.Attempt().Digest == two.Attempt().Digest || one.Attempt().SessionID != s.ID {
		t.Fatal("attempts need independent references in the original session")
	}
	wire := one.Arguments()
	clear(wire)
	if !json.Valid(one.Arguments()) {
		t.Fatal("caller replaced the trusted arguments")
	}
	i.Gateway = i.Origin
	if _, err := shared.Prepare(s, i, args); err == nil {
		t.Fatal("origin also accepted as gateway")
	}
}

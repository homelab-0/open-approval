//go:build helm

package ci

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Render through Helm's public interface. The schema validator alone cannot
// check that a Deployment uses the right account, credentials and endpoints.
type container struct {
	Env          []struct{ Name, Value string }
	VolumeMounts []struct {
		Name     string
		Path     string `yaml:"mountPath"`
		ReadOnly bool   `yaml:"readOnly"`
	} `yaml:"volumeMounts"`
	Ports []struct {
		Port int `yaml:"containerPort"`
	}
	Readiness struct {
		HTTP struct{ Path string } `yaml:"httpGet"`
	} `yaml:"readinessProbe"`
}

type selector struct {
	Labels map[string]string `yaml:"matchLabels"`
}
type peer struct {
	Namespace selector `yaml:"namespaceSelector"`
	Pod       selector `yaml:"podSelector"`
}
type rule struct {
	Ports []struct {
		Port     int
		Protocol string
	}
	From, To []peer
}

type resource struct {
	Kind      string
	Metadata  struct{ Name string }
	Automount *bool `yaml:"automountServiceAccountToken"`
	Spec      struct {
		Selector    map[string]any
		PodSelector selector `yaml:"podSelector"`
		Ingress     []rule
		Egress      []rule
		PolicyTypes []string `yaml:"policyTypes"`
		Ports       []struct {
			Port   int
			Target int `yaml:"targetPort"`
		}
		Template struct {
			Spec struct {
				DNSConfig  map[string]any `yaml:"dnsConfig"`
				Containers []container
				Volumes    []struct {
					Name string
					CSI  *struct {
						Driver   string
						ReadOnly bool `yaml:"readOnly"`
					}
					Secret any
				}
				Account   string `yaml:"serviceAccountName"`
				Automount *bool  `yaml:"automountServiceAccountToken"`
			}
		}
	}
}

func chart(t *testing.T, values string) map[string]resource {
	t.Helper()
	cmd := exec.Command("helm", "template", "approval", "../../charts/open-approval", "--namespace", "approvals", "-f", "-")
	cmd.Stdin = bytes.NewBufferString(values)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	resources := map[string]resource{}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var item resource
		if err := dec.Decode(&item); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if item.Kind == "" {
			continue
		}
		key := item.Kind + "/" + item.Metadata.Name
		if _, ok := resources[key]; ok {
			t.Fatalf("duplicate %s", key)
		}
		resources[key] = item
	}
	return resources
}

func requireAccount(t *testing.T, resources map[string]resource, deployment, account string) {
	t.Helper()
	pod := resources["Deployment/"+deployment].Spec.Template.Spec
	sa := resources["ServiceAccount/"+account]
	if pod.Account != account || sa.Kind == "" || sa.Automount == nil || *sa.Automount || pod.Automount == nil || *pod.Automount {
		t.Fatalf("%s must use its own tokenless ServiceAccount %s, got %q", deployment, account, pod.Account)
	}
}

func TestChartCompatibilityAccounts(t *testing.T) {
	items := chart(t, "gate: {enabled: true}")
	requireAccount(t, items, "oa-approval", "oa-approval-service")
	requireAccount(t, items, "oa-approval-gate", "oa-approval-gate")
	if _, ok := items["Deployment/oa-approval-protected-gate"]; ok {
		t.Fatal("protected Gate must be opt-in")
	}
}

const chartValues = `image:
  digest: sha256:0000000000000000000000000000000000000000000000000000000000000001
networkPolicy:
  enabled: true
workload:
  enabled: true
  trustDomain: example.org
  clients:
    - namespace: agents
      serviceAccount: research
      podLabels: {app: research}
`

func TestChartPolicyDispatch(t *testing.T) {
	for _, input := range []string{"", "policyDispatch: true\n"} {
		seen := 0
		for key, item := range chart(t, chartValues+"gate: {enabled: true}\n"+input) {
			for _, c := range item.Spec.Template.Spec.Containers {
				for _, env := range c.Env {
					if env.Name != "OA_POLICY_DISPATCH" {
						continue
					}
					if key != "Deployment/oa-approval" || env.Value != "true" || input == "" {
						t.Fatalf("unexpected dispatch setting on %s", key)
					}
					seen++
				}
			}
		}
		if input != "" && seen != 1 {
			t.Fatalf("expected only the service to be prepared, got %d settings", seen)
		}
	}
}

func TestChartPodDNS(t *testing.T) {
	const values = chartValues + "gate: {enabled: true}\n"
	for key, item := range chart(t, values) {
		if item.Spec.Template.Spec.DNSConfig != nil {
			t.Fatalf("%s overrides cluster DNS by default", key)
		}
	}
	items := chart(t, values+`dnsConfig:
  service:
    searches: [example.org]
  gate:
    options: [{name: rotate}]
  protectedGate:
    options: [{name: timeout, value: "1"}, {name: attempts, value: "2"}]
`)
	for key, want := range map[string]map[string]any{
		"Deployment/oa-approval":      {"searches": []any{"example.org"}},
		"Deployment/oa-approval-gate": {"options": []any{map[string]any{"name": "rotate"}}},
		"Deployment/oa-approval-protected-gate": {"options": []any{
			map[string]any{"name": "timeout", "value": "1"}, map[string]any{"name": "attempts", "value": "2"},
		}},
		"Job/oa-approval-db": nil,
	} {
		if got := items[key].Spec.Template.Spec.DNSConfig; !reflect.DeepEqual(got, want) {
			t.Errorf("%s DNS = %v, want %v", key, got, want)
		}
	}
}

func TestChartProtectedListeners(t *testing.T) {
	for _, compat := range []bool{false, true} {
		values := chartValues
		if compat {
			values += "gate: {enabled: true}\n"
		}
		items := chart(t, values)
		const service = "oa-approval-service"
		const gate = "oa-approval-protected-gate"
		const prefix = "spiffe://example.org/ns/approvals/sa/"
		requireAccount(t, items, "oa-approval", service)
		requireAccount(t, items, gate, gate)
		for _, spec := range []struct {
			name, svc, component, ready, addr, local, peers string
			port                                            int
		}{
			{"oa-approval", "oa-approval-protected-api", "service", "/readyz", ":8444", prefix + service, prefix + gate, 8444},
			{gate, gate, "protected-gate", "/readyz/identity", ":8443", prefix + gate, "spiffe://example.org/ns/agents/sa/research", 8443},
		} {
			pod := items["Deployment/"+spec.name].Spec.Template.Spec
			if len(pod.Containers) != 1 {
				t.Fatalf("expected one container for %s", spec.name)
			}
			c := pod.Containers[0]
			hasPort, hasDriver, hasMount := false, false, false
			for _, p := range c.Ports {
				if p.Port == spec.port {
					hasPort = true
				}
			}
			for _, v := range pod.Volumes {
				if v.Name == "workload-api" && v.CSI != nil && v.CSI.Driver == "csi.spiffe.io" && v.CSI.ReadOnly {
					hasDriver = true
				}
				if spec.name == gate && v.Secret != nil {
					t.Fatal("credential Secret on protected Gate")
				}
			}
			for _, m := range c.VolumeMounts {
				if m.Name == "workload-api" && m.Path == "/spiffe-workload-api" && m.ReadOnly {
					hasMount = true
				}
			}
			if !hasPort || !hasDriver || !hasMount || c.Readiness.HTTP.Path != spec.ready {
				t.Fatalf("wrong protected wiring on %s", spec.name)
			}
			env := map[string]string{}
			for _, v := range c.Env {
				env[v.Name] = v.Value
			}
			if env["OA_SPIFFE_ID"] != spec.local || env["OA_SPIFFE_PEERS"] != spec.peers || env["OA_WORKLOAD_ADDR"] != spec.addr || env["SPIFFE_ENDPOINT_SOCKET"] != "unix:///spiffe-workload-api/spire-agent.sock" {
				t.Fatalf("wrong identities on %s", spec.name)
			}
			if spec.name == gate && (env["OA_SPIFFE_SERVICE_ID"] != prefix+service || env["OA_WORKLOAD_SERVICE_URL"] != "https://oa-approval-protected-api:8444" || len(env) != 6) {
				t.Fatal("Gate must authenticate only to the protected service")
			}
			svc := items["Service/"+spec.svc].Spec
			if svc.Selector["app.kubernetes.io/component"] != spec.component || len(svc.Ports) != 1 || svc.Ports[0].Port != spec.port || svc.Ports[0].Target != spec.port {
				t.Fatalf("wrong routing for %s", spec.svc)
			}
		}
		legacy, ok := items["Deployment/oa-approval-gate"]
		if ok != compat {
			t.Fatal("compatibility mode changed")
		}
		if ok {
			c := legacy.Spec.Template.Spec.Containers[0]
			if c.Readiness.HTTP.Path != "/readyz" || len(c.Env) > 0 || len(c.VolumeMounts) != 1 || c.VolumeMounts[0].Name != "gate" {
				t.Fatal("compatibility Gate inherited protected configuration")
			}
		}
	}
}

func TestChartNoWorkloadByDefault(t *testing.T) {
	for name, item := range chart(t, "{}") {
		if strings.Contains(name, "protected") {
			t.Fatal(name)
		}
		if item.Kind != "Deployment" {
			continue
		}
		pod := item.Spec.Template.Spec
		for _, v := range pod.Volumes {
			if v.CSI != nil {
				t.Fatal("unexpected CSI mount")
			}
		}
		for _, e := range pod.Containers[0].Env {
			if strings.Contains(e.Name, "SPIFFE") || strings.Contains(e.Name, "WORKLOAD") {
				t.Fatal(e.Name)
			}
		}
	}
}

func TestChartProtectedNetworkPolicy(t *testing.T) {
	items := chart(t, chartValues+"gate: {enabled: true}\n")
	const component = "app.kubernetes.io/component"
	gate := items["NetworkPolicy/oa-approval-protected-gate"].Spec
	if strings.Join(gate.PolicyTypes, ",") != "Ingress,Egress" || len(gate.Egress) != 2 {
		t.Fatal("protected Gate must restrict both directions and allow only service and DNS egress")
	}
	api, dns := gate.Egress[0], gate.Egress[1]
	if len(api.Ports) != 1 || api.Ports[0].Port != 8444 || api.Ports[0].Protocol != "TCP" ||
		len(api.To) != 1 || api.To[0].Pod.Labels[component] != "service" || api.To[0].Pod.Labels["app.kubernetes.io/instance"] != "approval" || api.To[0].Namespace.Labels != nil {
		t.Fatal("protected Gate must reach only its release's protected API")
	}
	if len(dns.Ports) != 2 || dns.Ports[0].Port != 53 || dns.Ports[1].Port != 53 || dns.Ports[0].Protocol != "UDP" || dns.Ports[1].Protocol != "TCP" {
		t.Fatal("expected TCP and UDP DNS ports")
	}
	for name, want := range map[string]struct {
		port                      int
		target, source, namespace string
	}{
		"oa-approval-api":            {8444, "service", "protected-gate", ""},
		"oa-approval-protected-gate": {8443, "protected-gate", "research", "agents"},
	} {
		policy := items["NetworkPolicy/"+name].Spec
		if policy.PodSelector.Labels[component] != want.target {
			t.Fatalf("missing or misdirected %s", name)
		}
		matches := 0
		for _, r := range policy.Ingress {
			if len(r.Ports) == 0 {
				t.Fatalf("unrestricted ports on %s", name)
			}
			for _, p := range r.Ports {
				if p.Port != want.port {
					continue
				}
				matches++
				if len(r.From) != 1 {
					t.Fatalf("unexpected sources on %s", name)
				}
				from := r.From[0]
				key := component
				if want.namespace != "" {
					key = "app"
				}
				if from.Pod.Labels[key] != want.source || from.Namespace.Labels["kubernetes.io/metadata.name"] != want.namespace {
					t.Fatalf("unexpected selector on %s", name)
				}
			}
		}
		if matches != 1 {
			t.Fatalf("%d rules on %d", matches, want.port)
		}
	}
}

func TestChartProtectedOperationReadinessAndDownstreamIsolation(t *testing.T) {
	values := chartValues + `  existingSecret: reports-v2
  servers:
    - name: crm
      port: 8000
      podLabels: {app: crm}
gate:
  enabled: true
`
	items := chart(t, values)
	gate := items["Deployment/oa-approval-protected-gate"].Spec.Template.Spec
	c := gate.Containers[0]
	if c.Readiness.HTTP.Path != "/readyz/workload" {
		t.Fatal("an activated Gate must verify operation readiness")
	}
	if len(gate.Volumes) != 2 || len(c.VolumeMounts) != 2 || !c.VolumeMounts[1].ReadOnly || c.VolumeMounts[1].Path != "/etc/open-approval/protected" {
		t.Fatal("protected routes Secret must be read-only and distinct from the CSI socket")
	}
	configured := false
	for _, e := range c.Env {
		if e.Name == "OA_PROTECTED_GATE_CONFIG" && e.Value == "/etc/open-approval/protected/routes.yaml" {
			configured = true
		}
	}
	if !configured {
		t.Fatal("Gate never loads the configured bindings")
	}
	policy := items["NetworkPolicy/oa-approval-protected-gate"].Spec
	if len(policy.Egress) != 3 || len(policy.Egress[2].To) != 1 || policy.Egress[2].To[0].Pod.Labels["app"] != "crm" || policy.Egress[2].Ports[0].Port != 8000 {
		t.Fatal("wrong protected Gate egress")
	}
	downstream := items["NetworkPolicy/oa-approval-protected-mcp-crm"].Spec
	if downstream.PodSelector.Labels["app"] != "crm" || len(downstream.Ingress) != 1 || len(downstream.Ingress[0].From) != 1 ||
		downstream.Ingress[0].From[0].Pod.Labels["app.kubernetes.io/component"] != "protected-gate" || downstream.Ingress[0].Ports[0].Port != 8000 {
		t.Fatal("a protected provider must only admit this protected Gate")
	}
}

func TestChartProtectedProviderNamespaces(t *testing.T) {
	items := chart(t, chartValues+`  existingSecret: providers
  servers:
    - {name: remote, namespace: records, port: 8448, podLabels: {run: crm}}
    - {name: local, namespace: approvals, port: 8000, podLabels: {run: local, marker: ""}}
`)
	egress := items["NetworkPolicy/oa-approval-protected-gate"].Spec.Egress
	if len(egress) != 4 {
		t.Fatal("expected only API, DNS and two provider rules")
	}
	for i, want := range []struct {
		port           int
		app, namespace string
	}{{8448, "crm", "records"}, {8000, "local", ""}} {
		r := egress[i+2]
		if len(r.Ports) != 1 || r.Ports[0].Port != want.port || r.Ports[0].Protocol != "TCP" ||
			len(r.To) != 1 || r.To[0].Pod.Labels["run"] != want.app ||
			r.To[0].Namespace.Labels["kubernetes.io/metadata.name"] != want.namespace {
			t.Fatalf("expected one peer matching both namespace and pod on %d", want.port)
		}
	}
	if marker, ok := egress[3].To[0].Pod.Labels["marker"]; !ok || marker != "" {
		t.Fatal("missing existing empty-valued provider label")
	}
	if _, ok := items["NetworkPolicy/oa-approval-protected-mcp-remote"]; ok {
		t.Fatal("remote provider must not create a chart-owned ingress rule")
	}
	if _, ok := items["NetworkPolicy/oa-approval-protected-mcp-local"]; !ok {
		t.Fatal("explicit release namespace must retain provider ingress protection")
	}
}

func TestChartInboxAndMetricsSources(t *testing.T) {
	const controls = `  enabled: true
  inboxSources:
    - {namespace: edge, podLabels: {app: ingress}}
  metricsSources:
    - {namespace: observability, podLabels: {app: collector}}
`
	for _, tc := range []struct {
		name, values string
		want         map[int]string
	}{
		{"protected defaults", chartValues, map[int]string{}},
		{"separate allowlists", strings.Replace(chartValues, "  enabled: true\n", controls, 1),
			map[int]string{8080: "edge/ingress", 9090: "observability/collector"}},
		{"external policies", "networkPolicy: {enabled: true, inboxSources: [], metricsSources: []}", map[int]string{}},
		{"compatibility defaults", "networkPolicy: {enabled: true}", map[int]string{8080: "all", 9090: "all"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items := chart(t, tc.values)
			service, ok := items["NetworkPolicy/oa-approval-api"]
			if !ok || strings.Join(service.Spec.PolicyTypes, ",") != "Ingress" {
				t.Fatal("service requires an ingress policy even without allow rules")
			}
			for _, rule := range service.Spec.Ingress {
				if len(rule.Ports) == 0 {
					t.Fatal("unrestricted service ingress")
				}
				for _, p := range rule.Ports {
					if p.Port == 8444 {
						continue
					}
					source := "all"
					if len(rule.From) == 1 {
						from := rule.From[0]
						source = from.Namespace.Labels["kubernetes.io/metadata.name"] + "/" + from.Pod.Labels["app"]
					}
					if len(rule.From) > 1 || tc.want[p.Port] != source {
						t.Fatalf("unexpected ingress for %d from %q", p.Port, source)
					}
					delete(tc.want, p.Port)
				}
			}
			if len(tc.want) != 0 {
				t.Fatalf("missing ingress %v", tc.want)
			}
		})
	}
}

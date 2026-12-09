package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestFormatParseID(t *testing.T) {
	cases := []struct{ project, env, path, key, id string }{
		{"backend", "prod", "/", "API_KEY", "backend/prod/API_KEY"},
		{"backend", "prod", "/db/creds", "PASSWORD", "backend/prod/db/creds/PASSWORD"},
	}
	for _, c := range cases {
		if got := FormatID(c.project, c.env, c.path, c.key); got != c.id {
			t.Fatalf("FormatID = %q, want %q", got, c.id)
		}
		p, e, pa, k, err := ParseID(c.id)
		if err != nil || p != c.project || e != c.env || pa != c.path || k != c.key {
			t.Fatalf("ParseID(%q) = %q %q %q %q %v", c.id, p, e, pa, k, err)
		}
	}
	for _, bad := range []string{"a/b", "a//b/c", ""} {
		if _, _, _, _, err := ParseID(bad); err == nil {
			t.Fatalf("ParseID(%q) should fail", bad)
		}
	}
}

// mockAgent is an in-memory Keysquid agent secrets API.
type mockAgent struct {
	mu       sync.Mutex
	values   map[string]string // "<path>|<key>"
	versions map[string]int
	comments map[string]string
	srv      *httptest.Server
}

func newMockAgent(t *testing.T) *mockAgent {
	m := &mockAgent{values: map[string]string{"/|DB_URL": "postgres://x", "/|API_KEY": "k1", "/sub|NESTED": "n"}, versions: map[string]int{}, comments: map[string]string{}}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

var secretPathRE = regexp.MustCompile(`^/v1/secrets(?:/([^/]+))?$`)

func (m *mockAgent) handle(w http.ResponseWriter, r *http.Request) {
	send := func(status int, v any) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.URL.Path == "/v1/auth/universal/login" {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b["clientId"] != "cid" || b["clientSecret"] != "csecret" {
			send(401, map[string]any{"error": map[string]string{"message": "invalid credentials"}})
			return
		}
		send(200, map[string]any{"accessToken": "kwt_test", "expiresIn": 3600})
		return
	}
	if r.Header.Get("Authorization") != "Bearer kwt_test" {
		send(401, map[string]any{"error": map[string]string{"message": "missing or expired access token"}})
		return
	}
	mm := secretPathRE.FindStringSubmatch(r.URL.Path)
	q := r.URL.Query()
	if mm == nil || q.Get("project") != "backend" || q.Get("env") != "dev" {
		send(404, map[string]any{"error": map[string]string{"message": "not found"}})
		return
	}
	p := q.Get("path")
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Method == "PUT" {
		var b struct{ Value, Comment string }
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &b)
		k := p + "|" + mm[1]
		m.values[k] = b.Value
		m.comments[k] = b.Comment
		m.versions[k]++
		send(200, map[string]any{"ok": true, "key": mm[1], "path": p, "version": m.versions[k]})
		return
	}
	var out []map[string]string
	for k, v := range m.values {
		parts := strings.SplitN(k, "|", 2)
		if parts[0] == p || (q.Get("recursive") == "true" && strings.HasPrefix(parts[0], strings.TrimSuffix(p, "/")+"/")) {
			out = append(out, map[string]string{"key": parts[1], "value": v, "path": parts[0]})
		}
	}
	send(200, map[string]any{"secrets": out, "warnings": []string{}})
}

func (m *mockAgent) get(k string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.values[k]
	return v, ok
}

func (m *mockAgent) set(k, v string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[k] = v
}

var factories = map[string]func() (tfprotov6.ProviderServer, error){
	"keysquid": providerserver.NewProtocol6WithError(New("test")()),
}

func providerBlock(url string) string {
	return fmt.Sprintf(`
provider "keysquid" {
  agent_url     = %q
  client_id     = "cid"
  client_secret = "csecret"
}
`, url)
}

func TestAccSecretsAndSecret(t *testing.T) {
	m := newMockAgent(t)
	cfg := func(value, comment string) string {
		return providerBlock(m.srv.URL) + fmt.Sprintf(`
data "keysquid_secrets" "all" {
  project   = "backend"
  env       = "dev"
  recursive = true
}

resource "keysquid_secret" "flag" {
  project = "backend"
  env     = "dev"
  key     = "FEATURE_FLAG"
  value   = %q
  comment = %q
}

resource "keysquid_secret" "nested" {
  project          = "backend"
  env              = "dev"
  path             = "/sub"
  key              = "WO_SECRET"
  value_wo         = "never-in-state"
  value_wo_version = 1
}
`, value, comment)
	}
	agentHas := func(k, want string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			if v, ok := m.get(k); !ok || v != want {
				return fmt.Errorf("agent has %s=%q (exists %v), want %q", k, v, ok, want)
			}
			return nil
		}
	}
	noValueWOInState := func(s *terraform.State) error {
		attrs := s.RootModule().Resources["keysquid_secret.nested"].Primary.Attributes
		if v, ok := attrs["value_wo"]; ok && v != "" {
			return fmt.Errorf("value_wo stored in state")
		}
		for _, v := range attrs {
			if v == "never-in-state" {
				return fmt.Errorf("write-only value leaked into state")
			}
		}
		return nil
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             agentHas("/|FEATURE_FLAG", "on-2"), // destroy keeps the secret in Keysquid
		Steps: []resource.TestStep{
			{
				Config: cfg("on", "first"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.keysquid_secrets.all", "secrets.DB_URL", "postgres://x"),
					resource.TestCheckResourceAttr("data.keysquid_secrets.all", "secrets.NESTED", "n"),
					resource.TestCheckResourceAttr("data.keysquid_secrets.all", "id", "backend/dev/"),
					resource.TestCheckResourceAttr("keysquid_secret.flag", "id", "backend/dev/FEATURE_FLAG"),
					resource.TestCheckResourceAttr("keysquid_secret.flag", "path", "/"),
					resource.TestCheckResourceAttr("keysquid_secret.flag", "version", "1"),
					resource.TestCheckResourceAttr("keysquid_secret.nested", "id", "backend/dev/sub/WO_SECRET"),
					agentHas("/|FEATURE_FLAG", "on"),
					agentHas("/sub|WO_SECRET", "never-in-state"),
					noValueWOInState,
				),
			},
			{
				Config: cfg("on-2", "second"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("keysquid_secret.flag", "version", "2"),
					agentHas("/|FEATURE_FLAG", "on-2"),
				),
			},
			{
				// Someone changes the value outside Terraform: the plan shows drift and apply puts it back.
				PreConfig: func() { m.set("/|FEATURE_FLAG", "tampered") },
				Config:    cfg("on-2", "second"),
				Check:     agentHas("/|FEATURE_FLAG", "on-2"),
			},
			{
				ResourceName:            "keysquid_secret.flag",
				ImportState:             true,
				ImportStateId:           "backend/dev/FEATURE_FLAG",
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"comment", "version"},
			},
		},
	})
}

func TestAccBadCredentials(t *testing.T) {
	m := newMockAgent(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{{
			Config: fmt.Sprintf(`
provider "keysquid" {
  agent_url     = %q
  client_id     = "cid"
  client_secret = "wrong"
}
data "keysquid_secrets" "x" {
  project = "backend"
  env     = "dev"
}
`, m.srv.URL),
			ExpectError: regexp.MustCompile(`invalid credentials`),
		}},
	})
}

func TestAccValidation(t *testing.T) {
	m := newMockAgent(t)
	for _, c := range []struct{ body, err string }{
		{`value = "a"` + "\n" + `value_wo = "b"`, `Set either value or value_wo`},
		{``, `Set value or value_wo`},
	} {
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{{
				Config:      providerBlock(m.srv.URL) + fmt.Sprintf("resource \"keysquid_secret\" \"x\" {\n project = \"backend\"\n env = \"dev\"\n key = \"K\"\n %s\n}\n", c.body),
				ExpectError: regexp.MustCompile(c.err),
			}},
		})
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{{
			Config:      providerBlock(m.srv.URL) + "resource \"keysquid_secret\" \"x\" {\n project = \"backend\"\n env = \"dev\"\n key = \"1bad\"\n value = \"v\"\n}\n",
			ExpectError: regexp.MustCompile(`Invalid key`),
		}},
	})
}

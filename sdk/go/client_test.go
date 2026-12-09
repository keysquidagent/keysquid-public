package keysquid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type call struct {
	Method, Path, Auth string
	Query              map[string]string
	Body               map[string]any
}

type agent struct {
	mu          sync.Mutex
	calls       []call
	valid       map[string]bool
	n           int
	expiresIn   int
	failures    []any // int status, "drop", time.Duration
	loginStatus int
	store       map[[2]string]string
	srv         *httptest.Server
}

var loginRE = regexp.MustCompile(`^/v1/auth/([a-z-]+)/login$`)
var secretRE = regexp.MustCompile(`^/v1/secrets(?:/([^/]+))?$`)

func newAgent(t *testing.T) *agent {
	a := &agent{valid: map[string]bool{}, expiresIn: 3600, loginStatus: 200, store: map[[2]string]string{
		{"/", "DB_URL"}: "postgres://x", {"/", "API_KEY"}: "k1", {"/sub", "NESTED"}: "n",
	}}
	a.srv = httptest.NewServer(http.HandlerFunc(a.handle))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *agent) send(w http.ResponseWriter, status int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *agent) handle(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		_ = json.Unmarshal(b, &body)
	}
	q := map[string]string{}
	for k, v := range r.URL.Query() {
		q[k] = v[0]
	}
	a.mu.Lock()
	a.calls = append(a.calls, call{r.Method, r.URL.Path, r.Header.Get("Authorization"), q, body})
	var f any
	if len(a.failures) > 0 {
		f, a.failures = a.failures[0], a.failures[1:]
	}
	a.mu.Unlock()
	switch v := f.(type) {
	case string:
		hj, _ := w.(http.Hijacker)
		conn, _, _ := hj.Hijack()
		conn.Close()
		return
	case time.Duration:
		time.Sleep(v)
	case int:
		a.send(w, v, map[string]any{"error": map[string]string{"message": "boom"}})
		return
	}
	if loginRE.MatchString(r.URL.Path) {
		if a.loginStatus != 200 {
			a.send(w, a.loginStatus, map[string]any{"error": map[string]string{"message": "invalid credentials"}})
			return
		}
		a.mu.Lock()
		a.n++
		tok := fmt.Sprintf("kwt_tok%d", a.n)
		a.valid[tok] = true
		a.mu.Unlock()
		a.send(w, 200, map[string]any{"accessToken": tok, "expiresIn": a.expiresIn, "tokenType": "Bearer"})
		return
	}
	a.mu.Lock()
	ok := a.valid[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	a.mu.Unlock()
	if !ok {
		a.send(w, 401, map[string]any{"error": map[string]string{"message": "missing or expired access token"}})
		return
	}
	m := secretRE.FindStringSubmatch(r.URL.Path)
	path := q["path"]
	if r.Method == "PUT" {
		a.mu.Lock()
		a.store[[2]string{path, m[1]}] = body["value"].(string)
		a.mu.Unlock()
		a.send(w, 200, map[string]any{"ok": true, "key": m[1], "path": path, "version": 2})
		return
	}
	var items []Secret
	a.mu.Lock()
	for k, v := range a.store {
		items = append(items, Secret{Key: k[1], Value: v, Path: k[0]})
	}
	a.mu.Unlock()
	if m[1] != "" {
		for _, s := range items {
			if s.Key == m[1] && s.Path == path {
				a.send(w, 200, map[string]any{"secret": s})
				return
			}
		}
		a.send(w, 404, map[string]any{"error": map[string]string{"message": "secret not found"}})
		return
	}
	out := []Secret{}
	for _, s := range items {
		if (q["recursive"] == "true" && strings.HasPrefix(s.Path, path)) || s.Path == path {
			out = append(out, s)
		}
	}
	a.send(w, 200, map[string]any{"secrets": out, "warnings": []string{}})
}

func (a *agent) paths() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var p []string
	for _, c := range a.calls {
		p = append(p, c.Path)
	}
	return p
}

func count(xs []string, f func(string) bool) int {
	n := 0
	for _, x := range xs {
		if f(x) {
			n++
		}
	}
	return n
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func (a *agent) client(t *testing.T, auth Auth, mod func(*Config)) *Client {
	if auth == nil {
		auth = TokenAuth{Token: "kwi_x.y"}
	}
	cfg := Config{AgentURL: a.srv.URL, Auth: auth, Project: "backend", Env: "dev", RetryBaseDelay: time.Millisecond, Logger: quiet}
	if mod != nil {
		mod(&cfg)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var ctx = context.Background()

func TestUniversalLoginAndList(t *testing.T) {
	a := newAgent(t)
	r, err := a.client(t, UniversalAuth{"id", "sec"}, nil).ListSecrets(ctx, ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, s := range r.Secrets {
		keys = append(keys, s.Key)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "API_KEY,DB_URL" {
		t.Fatal(keys)
	}
	c0, c1 := a.calls[0], a.calls[1]
	if c0.Path != "/v1/auth/universal/login" || c0.Body["clientId"] != "id" || c0.Body["clientSecret"] != "sec" {
		t.Fatal(c0)
	}
	want := map[string]string{"project": "backend", "env": "dev", "path": "/", "recursive": "false", "expand": "true", "imports": "true"}
	if fmt.Sprint(c1.Query) != fmt.Sprint(want) || c1.Auth != "Bearer kwt_tok1" {
		t.Fatal(c1)
	}
}

func TestRecursiveAndScopeOverride(t *testing.T) {
	a := newAgent(t)
	r, err := a.client(t, nil, nil).ListSecrets(ctx, ListOptions{Scope: Scope{Project: "other"}, Recursive: true, SkipExpand: true})
	if err != nil || len(r.Secrets) != 3 {
		t.Fatal(err, r)
	}
	if a.calls[0].Body["token"] != "kwi_x.y" || a.calls[1].Query["project"] != "other" || a.calls[1].Query["expand"] != "false" {
		t.Fatal(a.calls)
	}
}

func TestGetSetCache(t *testing.T) {
	a := newAgent(t)
	c := a.client(t, nil, nil)
	for i := 0; i < 2; i++ {
		s, err := c.GetSecret(ctx, "DB_URL", Scope{})
		if err != nil || s.Value != "postgres://x" {
			t.Fatal(err, s)
		}
	}
	if count(a.paths(), func(p string) bool { return p == "/v1/secrets/DB_URL" }) != 1 {
		t.Fatal("expected cache hit")
	}
	r, err := c.SetSecret(ctx, "DB_URL", "postgres://y", "rotate", Scope{})
	if err != nil || r.Version != 2 || r.Key != "DB_URL" {
		t.Fatal(err, r)
	}
	if b := a.calls[len(a.calls)-1].Body; b["value"] != "postgres://y" || b["comment"] != "rotate" {
		t.Fatal(b)
	}
	if s, _ := c.GetSecret(ctx, "DB_URL", Scope{}); s.Value != "postgres://y" {
		t.Fatal("cache not invalidated")
	}
	if strings.Contains(fmt.Sprint(*r, Secret{Key: "K", Value: "hunter2"}), "hunter2") {
		t.Fatal("Secret.String leaks the value")
	}
}

func TestNotFound(t *testing.T) {
	a := newAgent(t)
	_, err := a.client(t, nil, nil).GetSecret(ctx, "NOPE", Scope{})
	if !IsNotFound(err) || len(a.calls) != 2 {
		t.Fatal(err, len(a.calls))
	}
}

func TestCacheTTLAndDisable(t *testing.T) {
	a := newAgent(t)
	c := a.client(t, nil, func(c *Config) { c.CacheTTL = 100 * time.Millisecond })
	c.ListSecrets(ctx, ListOptions{})
	c.ListSecrets(ctx, ListOptions{})
	time.Sleep(120 * time.Millisecond)
	c.ListSecrets(ctx, ListOptions{})
	if n := count(a.paths(), func(p string) bool { return p == "/v1/secrets" }); n != 2 {
		t.Fatal(n)
	}
	nc := a.client(t, nil, func(c *Config) { c.DisableCache = true })
	nc.ListSecrets(ctx, ListOptions{})
	r, _ := nc.ListSecrets(ctx, ListOptions{})
	if n := count(a.paths(), func(p string) bool { return p == "/v1/secrets" }); n != 4 {
		t.Fatal(n)
	}
	r.Secrets[0].Value = "mutated"
	r2, _ := c.ListSecrets(ctx, ListOptions{})
	for _, s := range r2.Secrets {
		if s.Value == "mutated" {
			t.Fatal("cache corrupted by caller")
		}
	}
}

func TestTokenRefreshAndRelogin(t *testing.T) {
	a := newAgent(t)
	a.expiresIn = 1 // refreshes 100ms early
	c := a.client(t, nil, func(c *Config) { c.DisableCache = true })
	c.ListSecrets(ctx, ListOptions{})
	time.Sleep(950 * time.Millisecond)
	c.ListSecrets(ctx, ListOptions{})
	if n := count(a.paths(), func(p string) bool { return strings.HasSuffix(p, "/login") }); n != 2 {
		t.Fatal("refresh", n)
	}
	a.expiresIn = 3600
	c.Logout()
	c.ListSecrets(ctx, ListOptions{})
	a.mu.Lock()
	a.valid = map[string]bool{}
	a.mu.Unlock()
	if _, err := c.ListSecrets(ctx, ListOptions{}); err != nil {
		t.Fatal(err)
	}
	p := a.paths()
	if strings.Join(p[len(p)-3:], ",") != "/v1/secrets,/v1/auth/token/login,/v1/secrets" {
		t.Fatal(p)
	}
}

func TestConcurrentSingleLogin(t *testing.T) {
	a := newAgent(t)
	c := a.client(t, nil, func(c *Config) { c.DisableCache = true })
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); c.ListSecrets(ctx, ListOptions{}) }()
	}
	wg.Wait()
	if n := count(a.paths(), func(p string) bool { return strings.HasSuffix(p, "/login") }); n != 1 {
		t.Fatal(n)
	}
}

func TestRetries(t *testing.T) {
	a := newAgent(t)
	a.failures = []any{503, "drop", 502}
	if _, err := a.client(t, nil, nil).ListSecrets(ctx, ListOptions{}); err != nil || len(a.calls) != 5 {
		t.Fatal(err, len(a.calls))
	}
	b := newAgent(t)
	b.failures = []any{500, 500, 500}
	_, err := b.client(t, nil, func(c *Config) { c.MaxRetries = 2 }).ListSecrets(ctx, ListOptions{})
	if e, ok := err.(*Error); !ok || e.Status != 500 || len(b.calls) != 3 {
		t.Fatal(err, len(b.calls))
	}
}

func TestBadCredentials(t *testing.T) {
	a := newAgent(t)
	a.loginStatus = 401
	_, err := a.client(t, UniversalAuth{"a", "supersecret"}, nil).ListSecrets(ctx, ListOptions{})
	if !IsAuthError(err) || strings.Contains(err.Error(), "supersecret") || len(a.calls) != 1 {
		t.Fatal(err)
	}
}

func TestTimeout(t *testing.T) {
	a := newAgent(t)
	a.failures = []any{300 * time.Millisecond, 300 * time.Millisecond}
	_, err := a.client(t, nil, func(c *Config) { c.Timeout = 50 * time.Millisecond; c.MaxRetries = 1 }).ListSecrets(ctx, ListOptions{})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatal(err)
	}
}

func TestLoadIntoEnv(t *testing.T) {
	a := newAgent(t)
	t.Setenv("API_KEY", "local")
	t.Setenv("DB_URL", "")
	os.Unsetenv("DB_URL")
	c := a.client(t, nil, nil)
	set, err := c.LoadIntoEnv(ctx, ListOptions{}, false)
	if err != nil || len(set) != 1 || set[0] != "DB_URL" || os.Getenv("API_KEY") != "local" || os.Getenv("DB_URL") != "postgres://x" {
		t.Fatal(err, set)
	}
	c.LoadIntoEnv(ctx, ListOptions{}, true)
	if os.Getenv("API_KEY") != "k1" {
		t.Fatal("overwrite")
	}
}

func TestKubernetesRereadsToken(t *testing.T) {
	a := newAgent(t)
	f := filepath.Join(t.TempDir(), "token")
	os.WriteFile(f, []byte("jwt-one\n"), 0o600)
	c := a.client(t, KubernetesAuth{ClientID: "kid", TokenPath: f}, func(c *Config) { c.DisableCache = true })
	c.ListSecrets(ctx, ListOptions{})
	os.WriteFile(f, []byte("jwt-two"), 0o600)
	c.Logout()
	c.ListSecrets(ctx, ListOptions{})
	if a.calls[0].Path != "/v1/auth/kubernetes/login" || a.calls[0].Body["jwt"] != "jwt-one" || a.calls[2].Body["jwt"] != "jwt-two" || a.calls[0].Body["clientId"] != "kid" {
		t.Fatal(a.calls)
	}
}

func TestOIDCAndAWS(t *testing.T) {
	a := newAgent(t)
	a.client(t, OIDCAuth{ClientID: "oid", Method: "jwt", JWTProvider: func(context.Context) (string, error) { return "ey.jwt", nil }}, nil).ListSecrets(ctx, ListOptions{})
	if a.calls[0].Path != "/v1/auth/jwt/login" || a.calls[0].Body["jwt"] != "ey.jwt" {
		t.Fatal(a.calls[0])
	}
	b := newAgent(t)
	creds := func(context.Context) (AWSCredentials, error) {
		return AWSCredentials{AccessKeyID: "AKID", SecretAccessKey: "s"}, nil
	}
	b.client(t, AWSAuth{ClientID: "aid", Region: "us-west-2", Credentials: creds}, nil).ListSecrets(ctx, ListOptions{})
	raw, _ := base64.StdEncoding.DecodeString(b.calls[0].Body["iamRequestHeaders"].(string))
	var h map[string]string
	json.Unmarshal(raw, &h)
	if b.calls[0].Path != "/v1/auth/aws/login" || h["Host"] != "sts.us-west-2.amazonaws.com" || !strings.Contains(h["Authorization"], "Credential=AKID/") {
		t.Fatal(h)
	}
}

func TestAWSEnvCredentials(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKENV")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "x")
	t.Setenv("AWS_SESSION_TOKEN", "sess")
	c, err := ResolveAWSCredentials(ctx, "us-east-1", nil)
	if err != nil || c.AccessKeyID != "AKENV" || c.SessionToken != "sess" {
		t.Fatal(err, c)
	}
}

func TestRefusesRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/", http.StatusFound)
	}))
	defer srv.Close()
	c, _ := NewClient(Config{AgentURL: srv.URL, Auth: TokenAuth{"t"}, Project: "p", Env: "e", Logger: quiet})
	_, err := c.ListSecrets(ctx, ListOptions{})
	if e, ok := err.(*Error); !ok || e.Status != 302 {
		t.Fatal(err)
	}
}

func TestValidation(t *testing.T) {
	for _, u := range []string{"ftp://x", "https://u:p@x"} {
		if _, err := NewClient(Config{AgentURL: u, Auth: TokenAuth{"t"}}); err == nil {
			t.Fatal(u)
		}
	}
	if _, err := NewClient(Config{AgentURL: "https://x"}); err == nil {
		t.Fatal("auth required")
	}
}

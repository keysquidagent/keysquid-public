// Package keysquid is the Go SDK for Keysquid's secrets manager. It talks to your Keysquid agent, which decrypts inside your
// network; secret values never pass through Keysquid's cloud.
package keysquid

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Version of this SDK.
const Version = "0.1.0"

// Secret is one resolved secret.
type Secret struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Path  string `json:"path"`
}

// String hides the value so secrets don't end up in logs via %v.
func (s Secret) String() string { return fmt.Sprintf("Secret{%s%s}", s.Path, s.Key) }

// Scope selects project, environment and folder. Empty fields fall back to the client's defaults.
type Scope struct{ Project, Env, Path string }

// ListOptions for ListSecrets. Expand and IncludeImports default to true; set the Skip* fields to turn them off.
type ListOptions struct {
	Scope
	Recursive   bool
	SkipExpand  bool
	SkipImports bool
}

// ListResult is the response of ListSecrets.
type ListResult struct {
	Secrets  []Secret
	Warnings []string
}

// SetResult is the response of SetSecret.
type SetResult struct {
	Key     string `json:"key"`
	Path    string `json:"path"`
	Version int    `json:"version"`
}

// Config configures a Client.
type Config struct {
	// AgentURL, e.g. https://keysquid-agent.keysquid.svc:8787. Defaults to KEYSQUID_AGENT_URL.
	AgentURL string
	Auth     Auth
	// Defaults for calls that leave Scope fields empty (fall back to KEYSQUID_PROJECT / KEYSQUID_ENV / KEYSQUID_PATH).
	Project, Env, Path string
	// CacheTTL for reads. 0 means the default (60s); use DisableCache to turn caching off.
	CacheTTL     time.Duration
	DisableCache bool
	// Timeout per HTTP request (default 30s).
	Timeout time.Duration
	// MaxRetries for network errors, 429 and 5xx. 0 means the default (3); negative disables retries.
	MaxRetries     int
	RetryBaseDelay time.Duration
	// HTTPClient to use. Its CheckRedirect is overridden so the bearer token never follows a redirect.
	HTTPClient *http.Client
	Logger     *slog.Logger
	UserAgent  string
}

type cacheEntry struct {
	at time.Time
	v  any
}

// Client is safe for concurrent use.
type Client struct {
	agentURL           string
	auth               Auth
	project, env, path string
	ttl                time.Duration
	timeout            time.Duration
	maxRetries         int
	baseDelay          time.Duration
	hc                 *http.Client
	log                *slog.Logger
	ua                 string
	loginMu            sync.Mutex
	tokMu              sync.RWMutex
	token              string
	refreshAt          time.Time
	cacheMu            sync.Mutex
	cache              map[string]cacheEntry
}

// NewClient validates cfg and returns a Client. It does not contact the agent.
func NewClient(cfg Config) (*Client, error) {
	raw := strings.TrimRight(firstNonEmpty(cfg.AgentURL, os.Getenv("KEYSQUID_AGENT_URL")), "/")
	if raw == "" {
		return nil, &Error{Message: "AgentURL is required (or set KEYSQUID_AGENT_URL)"}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, &Error{Message: "AgentURL must be an http(s) URL"}
	}
	if u.User != nil {
		return nil, &Error{Message: "AgentURL must not contain credentials"}
	}
	if cfg.Auth == nil {
		return nil, &Error{Message: "Auth is required"}
	}
	c := &Client{
		agentURL:   raw,
		auth:       cfg.Auth,
		project:    firstNonEmpty(cfg.Project, os.Getenv("KEYSQUID_PROJECT")),
		env:        firstNonEmpty(cfg.Env, os.Getenv("KEYSQUID_ENV")),
		path:       firstNonEmpty(cfg.Path, os.Getenv("KEYSQUID_PATH"), "/"),
		ttl:        cfg.CacheTTL,
		timeout:    cfg.Timeout,
		maxRetries: cfg.MaxRetries,
		baseDelay:  cfg.RetryBaseDelay,
		log:        cfg.Logger,
		ua:         firstNonEmpty(cfg.UserAgent, "keysquid-go/"+Version),
		cache:      map[string]cacheEntry{},
	}
	if c.ttl == 0 {
		c.ttl = 60 * time.Second
	}
	if cfg.DisableCache {
		c.ttl = 0
	}
	if c.timeout == 0 {
		c.timeout = 30 * time.Second
	}
	if c.maxRetries == 0 {
		c.maxRetries = 3
	} else if c.maxRetries < 0 {
		c.maxRetries = 0
	}
	if c.baseDelay == 0 {
		c.baseDelay = 250 * time.Millisecond
	}
	if c.log == nil {
		c.log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	}
	hc := http.Client{}
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.hc = &hc
	host := u.Hostname()
	if u.Scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" && os.Getenv("KEYSQUID_ALLOW_HTTP") == "" {
		c.log.Warn("keysquid: agent URL isn't https; only use plain HTTP on a private network", "origin", u.Scheme+"://"+u.Host)
	}
	return c, nil
}

// NewClientFromEnv uses KEYSQUID_AGENT_URL and KEYSQUID_TOKEN or KEYSQUID_CLIENT_ID/KEYSQUID_CLIENT_SECRET (like the CLI).
func NewClientFromEnv(cfg Config) (*Client, error) {
	if cfg.Auth == nil {
		if t := os.Getenv("KEYSQUID_TOKEN"); t != "" {
			cfg.Auth = TokenAuth{Token: t}
		} else if id, sec := os.Getenv("KEYSQUID_CLIENT_ID"), os.Getenv("KEYSQUID_CLIENT_SECRET"); id != "" && sec != "" {
			cfg.Auth = UniversalAuth{ClientID: id, ClientSecret: sec}
		} else {
			return nil, &Error{Message: "no credentials: set KEYSQUID_CLIENT_ID and KEYSQUID_CLIENT_SECRET (or KEYSQUID_TOKEN)"}
		}
	}
	return NewClient(cfg)
}

// ── Public API ──────────────────────────────────────────────────────────────

// ListSecrets lists secrets in a folder (and every readable subfolder with Recursive).
func (c *Client) ListSecrets(ctx context.Context, o ListOptions) (*ListResult, error) {
	q, err := c.scope(o.Scope)
	if err != nil {
		return nil, err
	}
	q.Set("recursive", fmt.Sprint(o.Recursive))
	q.Set("expand", fmt.Sprint(!o.SkipExpand))
	q.Set("imports", fmt.Sprint(!o.SkipImports))
	p := "/v1/secrets?" + q.Encode()
	v, err := c.cached(p, func() (any, error) {
		var r struct {
			Secrets  []Secret `json:"secrets"`
			Warnings []string `json:"warnings"`
		}
		if err := c.authed(ctx, "GET", p, nil, &r); err != nil {
			return nil, err
		}
		if r.Secrets == nil {
			r.Secrets = []Secret{}
		}
		if r.Warnings == nil {
			r.Warnings = []string{}
		}
		return &ListResult{Secrets: r.Secrets, Warnings: r.Warnings}, nil
	})
	if err != nil {
		return nil, err
	}
	src := v.(*ListResult)
	return &ListResult{Secrets: append([]Secret(nil), src.Secrets...), Warnings: append([]string(nil), src.Warnings...)}, nil
}

// GetSecret fetches one secret from exactly the scope's path. Use IsNotFound to test for a missing key.
func (c *Client) GetSecret(ctx context.Context, key string, s Scope) (*Secret, error) {
	if key == "" {
		return nil, &Error{Message: "key is required"}
	}
	q, err := c.scope(s)
	if err != nil {
		return nil, err
	}
	p := "/v1/secrets/" + url.PathEscape(key) + "?" + q.Encode()
	v, err := c.cached("get:"+p, func() (any, error) {
		var r struct{ Secret Secret }
		if err := c.authed(ctx, "GET", p, nil, &r); err != nil {
			return nil, err
		}
		return &r.Secret, nil
	})
	if err != nil {
		return nil, err
	}
	out := *v.(*Secret)
	return &out, nil
}

// SetSecret creates or updates a secret (needs write permission) and clears the read cache.
func (c *Client) SetSecret(ctx context.Context, key, value, comment string, s Scope) (*SetResult, error) {
	if key == "" {
		return nil, &Error{Message: "key is required"}
	}
	q, err := c.scope(s)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"value": value}
	if comment != "" {
		body["comment"] = comment
	}
	var r SetResult
	if err := c.authed(ctx, "PUT", "/v1/secrets/"+url.PathEscape(key)+"?"+q.Encode(), body, &r); err != nil {
		return nil, err
	}
	c.ClearCache()
	return &r, nil
}

// LoadIntoEnv sets secrets as environment variables. Existing variables win unless overwrite. Returns keys set.
func (c *Client) LoadIntoEnv(ctx context.Context, o ListOptions, overwrite bool) ([]string, error) {
	r, err := c.ListSecrets(ctx, o)
	if err != nil {
		return nil, err
	}
	for _, w := range r.Warnings {
		c.log.Warn("keysquid: " + w)
	}
	var set []string
	for _, s := range r.Secrets {
		if _, exists := os.LookupEnv(s.Key); exists && !overwrite {
			continue
		}
		if err := os.Setenv(s.Key, s.Value); err != nil {
			return set, err
		}
		set = append(set, s.Key)
	}
	return set, nil
}

// ClearCache drops cached reads.
func (c *Client) ClearCache() {
	c.cacheMu.Lock()
	c.cache = map[string]cacheEntry{}
	c.cacheMu.Unlock()
}

// Logout forces a fresh login on the next call.
func (c *Client) Logout() {
	c.tokMu.Lock()
	c.token = ""
	c.tokMu.Unlock()
}

// ── Internals ───────────────────────────────────────────────────────────────

func (c *Client) scope(s Scope) (url.Values, error) {
	p, e, pa := firstNonEmpty(s.Project, c.project), firstNonEmpty(s.Env, c.env), firstNonEmpty(s.Path, c.path, "/")
	if p == "" || e == "" {
		return nil, &Error{Message: "project and env are required (pass them, set them on the client, or set KEYSQUID_PROJECT / KEYSQUID_ENV)"}
	}
	return url.Values{"project": {p}, "env": {e}, "path": {pa}}, nil
}

func (c *Client) cached(key string, fn func() (any, error)) (any, error) {
	if c.ttl > 0 {
		c.cacheMu.Lock()
		e, ok := c.cache[key]
		c.cacheMu.Unlock()
		if ok && time.Since(e.at) < c.ttl {
			return e.v, nil
		}
	}
	v, err := fn()
	if err != nil {
		return nil, err
	}
	if c.ttl > 0 {
		c.cacheMu.Lock()
		if len(c.cache) > 1000 {
			c.cache = map[string]cacheEntry{}
		}
		c.cache[key] = cacheEntry{time.Now(), v}
		c.cacheMu.Unlock()
	}
	return v, nil
}

func (c *Client) currentToken() string {
	c.tokMu.RLock()
	defer c.tokMu.RUnlock()
	if c.token != "" && time.Now().Before(c.refreshAt) {
		return c.token
	}
	return ""
}

func (c *Client) accessToken(ctx context.Context) (string, error) {
	if t := c.currentToken(); t != "" {
		return t, nil
	}
	c.loginMu.Lock() // one login at a time; waiters reuse the result
	defer c.loginMu.Unlock()
	if t := c.currentToken(); t != "" {
		return t, nil
	}
	method, body, err := c.auth.loginPayload(ctx, c)
	if err != nil {
		return "", &Error{Message: "preparing login: " + err.Error()}
	}
	var r struct {
		AccessToken string  `json:"accessToken"`
		ExpiresIn   float64 `json:"expiresIn"`
	}
	if err := c.request(ctx, "POST", "/v1/auth/"+method+"/login", body, "", true, &r); err != nil {
		return "", err
	}
	if r.AccessToken == "" {
		return "", &Error{Status: 200, Message: "login response had no accessToken", Auth: true}
	}
	ttl := time.Duration(r.ExpiresIn * float64(time.Second))
	if ttl <= 0 {
		ttl = time.Hour
	}
	early := ttl / 10
	if early > time.Minute {
		early = time.Minute
	}
	c.tokMu.Lock()
	c.token, c.refreshAt = r.AccessToken, time.Now().Add(ttl-early)
	c.tokMu.Unlock()
	return r.AccessToken, nil
}

func (c *Client) authed(ctx context.Context, method, path string, body any, out any) error {
	tok, err := c.accessToken(ctx)
	if err != nil {
		return err
	}
	err = c.request(ctx, method, path, body, tok, false, out)
	var e *Error
	if errors.As(err, &e) && e.Status == 401 {
		c.Logout()
		if tok, err = c.accessToken(ctx); err != nil {
			return err
		}
		return c.request(ctx, method, path, body, tok, false, out)
	}
	return err
}

func (c *Client) request(ctx context.Context, method, path string, body any, token string, login bool, out any) error {
	for attempt := 0; ; attempt++ {
		err := c.once(ctx, method, path, body, token, login, out)
		var e *Error
		if err == nil || !errors.As(err, &e) || !e.Retryable || attempt >= c.maxRetries || ctx.Err() != nil {
			return err
		}
		d := c.baseDelay << attempt
		if d > 10*time.Second {
			d = 10 * time.Second
		}
		d = time.Duration(float64(d) * (0.5 + rand.Float64()/2))
		c.log.Debug("keysquid retry", "method", method, "path", strings.SplitN(path, "?", 2)[0], "attempt", attempt+1, "status", e.Status)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
	}
}

func (c *Client) once(ctx context.Context, method, path string, body any, token string, login bool, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	rctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, method, c.agentURL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.ua)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if rctx.Err() != nil {
			return &Error{Message: fmt.Sprintf("request to the agent timed out after %s", c.timeout), Retryable: true}
		}
		return &Error{Message: "could not reach the agent: " + err.Error(), Retryable: true}
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return &Error{Message: "reading the agent's response: " + err.Error(), Retryable: true}
	}
	if res.StatusCode >= 300 {
		var eb struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(data, &eb)
		msg := eb.Error.Message
		if msg == "" {
			msg = fmt.Sprintf("request failed (%d)", res.StatusCode)
		}
		return &Error{
			Status:    res.StatusCode,
			Message:   msg,
			Retryable: res.StatusCode == 429 || res.StatusCode >= 500,
			Auth:      login && (res.StatusCode == 401 || res.StatusCode == 403),
		}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &Error{Status: res.StatusCode, Message: "agent returned a non-JSON response"}
	}
	return nil
}

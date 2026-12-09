package keysquid

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"time"
)

// DefaultKubernetesTokenPath is where Kubernetes mounts the pod's service-account token.
const DefaultKubernetesTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// Auth is a machine-identity login method.
type Auth interface {
	loginPayload(ctx context.Context, c *Client) (method string, body map[string]any, err error)
}

// UniversalAuth logs in with a machine identity's client ID and client secret.
type UniversalAuth struct{ ClientID, ClientSecret string }

// TokenAuth logs in with an identity token ("kwi_<uuid>.<secret>").
type TokenAuth struct{ Token string }

// KubernetesAuth logs in with a service-account JWT, re-read from TokenPath at every login unless JWT/JWTProvider is set.
type KubernetesAuth struct {
	ClientID    string
	TokenPath   string
	JWT         string
	JWTProvider func(ctx context.Context) (string, error)
}

// AWSAuth signs sts:GetCallerIdentity with SigV4. Credentials default to ResolveAWSCredentials.
type AWSAuth struct {
	ClientID    string
	Region      string
	Credentials func(ctx context.Context) (AWSCredentials, error)
}

// OIDCAuth logs in with a JWT. Method is "oidc" (default), "jwt", "gcp", "azure" or "spiffe".
type OIDCAuth struct {
	ClientID    string
	JWT         string
	JWTProvider func(ctx context.Context) (string, error)
	Method      string
}

// CustomAuth sends Payload (plus clientId) to /v1/auth/<Method>/login, for tls-cert, oci, alicloud, ldap, ….
type CustomAuth struct {
	Method   string
	ClientID string
	Payload  func(ctx context.Context) (map[string]any, error)
}

func (a UniversalAuth) loginPayload(context.Context, *Client) (string, map[string]any, error) {
	return "universal", map[string]any{"clientId": a.ClientID, "clientSecret": a.ClientSecret}, nil
}

func (a TokenAuth) loginPayload(context.Context, *Client) (string, map[string]any, error) {
	return "token", map[string]any{"token": a.Token}, nil
}

func (a KubernetesAuth) loginPayload(ctx context.Context, _ *Client) (string, map[string]any, error) {
	jwt := a.JWT
	var err error
	if jwt == "" && a.JWTProvider != nil {
		jwt, err = a.JWTProvider(ctx)
	} else if jwt == "" {
		p := a.TokenPath
		if p == "" {
			p = DefaultKubernetesTokenPath
		}
		var b []byte
		b, err = os.ReadFile(p)
		jwt = strings.TrimSpace(string(b))
	}
	if err != nil {
		return "", nil, err
	}
	return "kubernetes", map[string]any{"clientId": a.ClientID, "jwt": jwt}, nil
}

func (a AWSAuth) loginPayload(ctx context.Context, c *Client) (string, map[string]any, error) {
	region := firstNonEmpty(a.Region, os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"), "us-east-1")
	var creds AWSCredentials
	var err error
	if a.Credentials != nil {
		creds, err = a.Credentials(ctx)
	} else {
		creds, err = ResolveAWSCredentials(ctx, region, nil)
	}
	if err != nil {
		return "", nil, err
	}
	p, err := SignedGetCallerIdentity(creds, region, time.Now())
	if err != nil {
		return "", nil, err
	}
	p["clientId"] = a.ClientID
	return "aws", p, nil
}

func (a OIDCAuth) loginPayload(ctx context.Context, _ *Client) (string, map[string]any, error) {
	jwt := a.JWT
	if jwt == "" && a.JWTProvider != nil {
		var err error
		if jwt, err = a.JWTProvider(ctx); err != nil {
			return "", nil, err
		}
	}
	if jwt == "" {
		return "", nil, errors.New("OIDCAuth needs JWT or JWTProvider")
	}
	return firstNonEmpty(a.Method, "oidc"), map[string]any{"clientId": a.ClientID, "jwt": jwt}, nil
}

var methodRE = regexp.MustCompile(`^[a-z-]{2,20}$`)

func (a CustomAuth) loginPayload(ctx context.Context, _ *Client) (string, map[string]any, error) {
	if !methodRE.MatchString(a.Method) {
		return "", nil, errors.New("invalid auth method")
	}
	p := map[string]any{}
	if a.Payload != nil {
		var err error
		if p, err = a.Payload(ctx); err != nil {
			return "", nil, err
		}
	}
	out := map[string]any{}
	for k, v := range p {
		out[k] = v
	}
	out["clientId"] = a.ClientID
	return a.Method, out, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

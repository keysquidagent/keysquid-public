package keysquid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

func xmlTag(xml, tag string) string {
	m := regexp.MustCompile("<" + tag + ">([^<]*)</" + tag + ">").FindStringSubmatch(xml)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func readTrim(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func doRead(ctx context.Context, hc *http.Client, req *http.Request, timeout time.Duration) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := hc.Do(req.WithContext(ctx))
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, b, err
}

func credsFromJSON(b []byte) (AWSCredentials, error) {
	var j struct{ AccessKeyId, SecretAccessKey, Token, Expiration string }
	if err := json.Unmarshal(b, &j); err != nil || j.AccessKeyId == "" || j.SecretAccessKey == "" {
		return AWSCredentials{}, errors.New("AWS credentials endpoint returned no keys")
	}
	exp, _ := time.Parse(time.RFC3339, j.Expiration)
	return AWSCredentials{AccessKeyID: j.AccessKeyId, SecretAccessKey: j.SecretAccessKey, SessionToken: j.Token, Expires: exp}, nil
}

// ResolveAWSCredentials finds credentials like the AWS SDKs: environment variables, web identity (EKS IRSA),
// container credentials (ECS / EKS Pod Identity), then EC2 IMDSv2.
func ResolveAWSCredentials(ctx context.Context, region string, hc *http.Client) (AWSCredentials, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	env := os.Getenv
	if env("AWS_ACCESS_KEY_ID") != "" && env("AWS_SECRET_ACCESS_KEY") != "" {
		return AWSCredentials{AccessKeyID: env("AWS_ACCESS_KEY_ID"), SecretAccessKey: env("AWS_SECRET_ACCESS_KEY"), SessionToken: env("AWS_SESSION_TOKEN")}, nil
	}
	if env("AWS_WEB_IDENTITY_TOKEN_FILE") != "" && env("AWS_ROLE_ARN") != "" {
		tok, err := readTrim(env("AWS_WEB_IDENTITY_TOKEN_FILE"))
		if err != nil {
			return AWSCredentials{}, err
		}
		session := env("AWS_ROLE_SESSION_NAME")
		if session == "" {
			session = fmt.Sprintf("keysquid-sdk-%d", time.Now().Unix())
		}
		form := url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"}, "RoleArn": {env("AWS_ROLE_ARN")}, "RoleSessionName": {session}, "WebIdentityToken": {tok}}
		req, _ := http.NewRequest("POST", "https://sts."+region+".amazonaws.com/", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		st, b, err := doRead(ctx, hc, req, 10*time.Second)
		if err != nil {
			return AWSCredentials{}, err
		}
		if st != 200 {
			return AWSCredentials{}, fmt.Errorf("AssumeRoleWithWebIdentity failed (%d)", st)
		}
		x := string(b)
		c := AWSCredentials{AccessKeyID: xmlTag(x, "AccessKeyId"), SecretAccessKey: xmlTag(x, "SecretAccessKey"), SessionToken: xmlTag(x, "SessionToken")}
		c.Expires, _ = time.Parse(time.RFC3339, xmlTag(x, "Expiration"))
		if c.AccessKeyID == "" || c.SecretAccessKey == "" {
			return AWSCredentials{}, errors.New("AssumeRoleWithWebIdentity returned no credentials")
		}
		return c, nil
	}
	if rel, full := env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"), env("AWS_CONTAINER_CREDENTIALS_FULL_URI"); rel != "" || full != "" {
		u := full
		if rel != "" {
			u = "http://169.254.170.2" + rel
		}
		req, _ := http.NewRequest("GET", u, nil)
		tok := env("AWS_CONTAINER_AUTHORIZATION_TOKEN")
		if f := env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); f != "" {
			var err error
			if tok, err = readTrim(f); err != nil {
				return AWSCredentials{}, err
			}
		}
		if tok != "" {
			req.Header.Set("Authorization", tok)
		}
		st, b, err := doRead(ctx, hc, req, 5*time.Second)
		if err != nil {
			return AWSCredentials{}, err
		}
		if st != 200 {
			return AWSCredentials{}, fmt.Errorf("container credentials endpoint returned %d", st)
		}
		return credsFromJSON(b)
	}
	if env("AWS_EC2_METADATA_DISABLED") != "true" {
		base := "http://169.254.169.254/latest"
		req, _ := http.NewRequest("PUT", base+"/api/token", nil)
		req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "300")
		st, tok, err := doRead(ctx, hc, req, time.Second)
		if err != nil || st != 200 {
			return AWSCredentials{}, errors.New("no AWS credentials found (env, web identity, container or instance metadata)")
		}
		get := func(p string) ([]byte, error) {
			r, _ := http.NewRequest("GET", base+p, nil)
			r.Header.Set("X-aws-ec2-metadata-token", string(tok))
			st, b, err := doRead(ctx, hc, r, time.Second)
			if err == nil && st != 200 {
				err = fmt.Errorf("IMDS returned %d", st)
			}
			return b, err
		}
		role, err := get("/meta-data/iam/security-credentials/")
		if err != nil {
			return AWSCredentials{}, err
		}
		name := strings.TrimSpace(strings.SplitN(string(role), "\n", 2)[0])
		b, err := get("/meta-data/iam/security-credentials/" + url.PathEscape(name))
		if err != nil {
			return AWSCredentials{}, err
		}
		return credsFromJSON(b)
	}
	return AWSCredentials{}, errors.New("no AWS credentials found (env, web identity, container or instance metadata)")
}

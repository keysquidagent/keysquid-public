package keysquid

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// AWSCredentials are AWS access keys. SessionToken is set for temporary credentials.
type AWSCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expires         time.Time
}

// String hides the secret key.
func (c AWSCredentials) String() string { return "AWSCredentials{" + c.AccessKeyID + ", ***}" }

const stsBody = "Action=GetCallerIdentity&Version=2011-06-15"

var spaceRE = regexp.MustCompile(`\s+`)

func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// SignV4 signs a request with AWS Signature Version 4 and returns the full header set to send
// (input headers plus Host, X-Amz-Date, X-Amz-Security-Token when present, and Authorization).
func SignV4(method, rawURL string, headers map[string]string, body, region, service string, creds AWSCredentials, t time.Time) (map[string]string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	stamp := t.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	out := map[string]string{}
	lower := map[string]bool{}
	for k, v := range headers {
		out[k] = v
		lower[strings.ToLower(k)] = true
	}
	if !lower["host"] {
		out["Host"] = u.Host
	}
	if !lower["x-amz-date"] {
		out["X-Amz-Date"] = stamp
	}
	if creds.SessionToken != "" && !lower["x-amz-security-token"] {
		out["X-Amz-Security-Token"] = creds.SessionToken
	}

	canon := map[string]string{}
	for k, v := range out {
		name := strings.ToLower(k)
		if name == "authorization" {
			continue
		}
		val := spaceRE.ReplaceAllString(strings.TrimSpace(v), " ")
		if prev, ok := canon[name]; ok {
			val = prev + "," + val
		}
		canon[name] = val
	}
	names := make([]string, 0, len(canon))
	for n := range canon {
		names = append(names, n)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, n := range names {
		ch.WriteString(n + ":" + canon[n] + "\n")
	}
	signed := strings.Join(names, ";")

	type kv struct{ k, v string }
	var pairs []kv
	for k, vs := range u.Query() {
		for _, v := range vs {
			pairs = append(pairs, kv{uriEncode(k), uriEncode(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	qs := make([]string, len(pairs))
	for i, p := range pairs {
		qs[i] = p.k + "=" + p.v
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if d, err := url.PathUnescape(s); err == nil {
			s = d
		}
		segs[i] = uriEncode(s)
	}
	path = strings.Join(segs, "/")

	creq := strings.Join([]string{strings.ToUpper(method), path, strings.Join(qs, "&"), ch.String(), signed, sha256Hex(body)}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	sts := strings.Join([]string{"AWS4-HMAC-SHA256", stamp, scope, sha256Hex(creq)}, "\n")
	k := hmacSHA256([]byte("AWS4"+creds.SecretAccessKey), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, sts))
	out["Authorization"] = fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", creds.AccessKeyID, scope, signed, sig)
	return out, nil
}

// SignedGetCallerIdentity builds the login payload for Keysquid's "aws" auth method.
func SignedGetCallerIdentity(creds AWSCredentials, region string, t time.Time) (map[string]any, error) {
	u := "https://sts." + region + ".amazonaws.com/"
	h, err := SignV4("POST", u, map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, stsBody, region, "sts", creds, t)
	if err != nil {
		return nil, err
	}
	hj, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	return map[string]any{
		"iamHttpRequestMethod": "POST",
		"iamRequestUrl":        b64([]byte(u)),
		"iamRequestBody":       b64([]byte(stsBody)),
		"iamRequestHeaders":    b64(hj),
	}, nil
}

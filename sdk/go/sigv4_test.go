package keysquid

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var (
	exCreds = AWSCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	exDate  = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
)

func TestSignV4DocExample(t *testing.T) {
	h, err := SignV4("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, "", "us-east-1", "iam", exCreds, exDate)
	if err != nil {
		t.Fatal(err)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if h["Authorization"] != want {
		t.Fatalf("got %s", h["Authorization"])
	}
}

func TestSignV4MatchesAWSSDK(t *testing.T) {
	c := exCreds
	c.SessionToken = "SESSIONTOKEN"
	h, err := SignV4("POST", "https://sts.us-west-2.amazonaws.com/?x*=1&a=b%20c",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, stsBody, "us-west-2", "sts", c, exDate)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h["Authorization"], "Signature=d6a424fe4038e8e04d670472c0fa9167ecd0bec07cf9083b68876028067a0e3a") {
		t.Fatalf("got %s", h["Authorization"])
	}
}

func TestSignedGetCallerIdentity(t *testing.T) {
	c := exCreds
	c.SessionToken = "tok"
	p, err := SignedGetCallerIdentity(c, "eu-west-1", exDate)
	if err != nil {
		t.Fatal(err)
	}
	dec := func(k string) string { b, _ := base64.StdEncoding.DecodeString(p[k].(string)); return string(b) }
	if dec("iamRequestBody") != stsBody || dec("iamRequestUrl") != "https://sts.eu-west-1.amazonaws.com/" {
		t.Fatal("bad body/url")
	}
	var h map[string]string
	if err := json.Unmarshal([]byte(dec("iamRequestHeaders")), &h); err != nil {
		t.Fatal(err)
	}
	if h["Host"] != "sts.eu-west-1.amazonaws.com" || h["X-Amz-Security-Token"] != "tok" ||
		!strings.Contains(h["Authorization"], "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token") {
		t.Fatalf("bad headers %v", h)
	}
	if strings.Contains(c.String(), c.SecretAccessKey) {
		t.Fatal("String() leaks the secret key")
	}
}

package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func TestValidJWTAcceptsOnlyBoundedGitHubShape(t *testing.T) {
	now := time.Date(2026, time.August, 21, 20, 0, 0, 0, time.UTC)
	encode := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	valid := fmt.Sprintf("Bearer %s.%s.signature", encode(`{"alg":"RS256","typ":"JWT"}`),
		encode(fmt.Sprintf(`{"iss":"123456","iat":%d,"exp":%d}`, now.Add(-time.Minute).Unix(), now.Add(8*time.Minute).Unix())))
	if !validJWT(valid, now) {
		t.Fatal("valid bounded JWT rejected")
	}
	for _, authorization := range []string{
		strings.Replace(valid, "Bearer ", "", 1),
		fmt.Sprintf("Bearer %s.%s.signature", encode(`{"alg":"none","typ":"JWT"}`), encode(`{"iss":"123456","iat":1,"exp":2}`)),
		fmt.Sprintf("Bearer %s.%s.signature", encode(`{"alg":"RS256","typ":"JWT","extra":true}`), encode(`{"iss":"123456","iat":1,"exp":2}`)),
		fmt.Sprintf("Bearer %s.%s.signature", encode(`{"alg":"RS256","typ":"JWT"}`),
			encode(fmt.Sprintf(`{"iss":"123456","iat":%d,"exp":%d}`, now.Unix(), now.Add(11*time.Minute).Unix()))),
	} {
		if validJWT(authorization, now) {
			t.Fatal("invalid JWT accepted")
		}
	}
}

func TestValidTokenRequestRequiresExactRepositoryAndReadScope(t *testing.T) {
	valid := `{"repository_ids":[654321],"permissions":{"contents":"read"}}`
	if !validTokenRequest(io.NopCloser(strings.NewReader(valid))) {
		t.Fatal("valid token request rejected")
	}
	for _, payload := range []string{
		`{"repository_ids":[654322],"permissions":{"contents":"read"}}`,
		`{"repository_ids":[654321,654322],"permissions":{"contents":"read"}}`,
		`{"repository_ids":[654321],"permissions":{"contents":"write"}}`,
		`{"repository_ids":[654321],"permissions":{"contents":"read","metadata":"read"}}`,
		`{"repository_ids":[654321],"permissions":{"contents":"read"},"token":"canary"}`,
	} {
		if validTokenRequest(io.NopCloser(strings.NewReader(payload))) {
			t.Fatal("invalid token request accepted")
		}
	}
}

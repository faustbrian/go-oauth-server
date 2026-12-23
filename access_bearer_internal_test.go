package oauthserver

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// Revocation and UserInfo admit a compact JWT only in the JWT profile; the
// opaque form, which also carries refresh tokens, stays admitted in both.
func TestAccessBearerSyntaxFollowsTheProfile(t *testing.T) {
	opaque := strings.Repeat("A", 43)
	jwt := "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1In0.c2ln"
	for _, row := range []struct {
		format   AccessFormat
		wire     string
		admitted bool
	}{
		{AccessFormatOpaque, opaque, true},
		{AccessFormatOpaque, jwt, false},
		{AccessFormatJWT, opaque, true},
		{AccessFormatJWT, jwt, true},
		{AccessFormatJWT, "a.b", false},
		{AccessFormatJWT, "a.b.c d", false},
		{AccessFormatJWT, "", false},
	} {
		if got := (Config{AccessFormat: row.format}).accessBearer(row.wire); got != row.admitted {
			t.Fatal("access bearer syntax", row.format, row.wire, got)
		}
	}
	if _, err := ParseRevocationForm("client_id=web&token="+jwt, nil); err != nil {
		t.Fatal("revocation form refused a compact access JWT", err)
	}
	if _, err := ParseRevocationForm("client_id=web&token=a.b", nil); err == nil {
		t.Fatal("revocation form accepted a malformed token")
	}
}

// Token exchange admits an access subject by the same profile rule.
func TestExchangeAccessSubjectFollowsTheProfile(t *testing.T) {
	opaque := strings.Repeat("A", 43)
	jwt := "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1In0.c2ln"
	client := Client{ID: "exchanger", HumanCodeExchange: true, Resource: "https://resource.example"}
	for _, row := range []struct {
		format   AccessFormat
		subject  string
		admitted bool
	}{
		{AccessFormatOpaque, opaque, true},
		{AccessFormatOpaque, jwt, false},
		{AccessFormatJWT, opaque, true},
		{AccessFormatJWT, jwt, true},
		{AccessFormatJWT, "a.b", false},
	} {
		r := TokenRequest{GrantType: TokenExchangeGrant, SubjectToken: row.subject, SubjectTokenType: AccessTokenType, Resource: client.Resource}
		if got := validExchangeRequest(r, client, nil, row.format); got != row.admitted {
			t.Fatal("exchange access subject", row.format, row.subject, got)
		}
	}
	form := "grant_type=" + url.QueryEscape(string(TokenExchangeGrant)) + "&subject_token_type=" + url.QueryEscape(AccessTokenType) + "&resource=" + url.QueryEscape(client.Resource) + "&subject_token="
	basic := []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("exchanger:"+opaque))}
	if _, err := ParseTokenFormWithClientAuthentication(form+jwt, basic); err != nil {
		t.Fatal("token form refused a compact access JWT subject", err)
	}
}

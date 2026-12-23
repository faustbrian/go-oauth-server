package oauthserver

import (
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

package oauthpostgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
)

func sessionAccessClaimsFixture() sessionAccessClaims {
	source := sessionAccessClaimSource{SessionID: "session-fictional", SessionVersion: 3, FamilyID: "family-fictional", FamilyVersion: 4}
	return sessionAccessClaims{
		Issuer: "https://issuer.example", Environment: "test", Audience: "https://resource.example",
		Subject: "opaque-subject-fictional", TenantID: "tenant-fictional",
		ClientID: "public-browser-fictional", ClientVersion: 2,
		GrantID: "grant-fictional", GrantVersion: 1,
		ConsentID: "consent-fictional", ConsentVersion: 5, ConsentGeneration: 6,
		Root: source, Parent: source,
		Authority:              sessionAccessClaimAuthority{Global: 7, Tenant: 8, User: 9, Identifier: 10, Credential: 11, Authorization: 12, Session: 13, Family: 14},
		SigningCompromiseEpoch: 1, Purpose: "session_access", IssuedAt: 1796169600, ExpiresAt: 1796169900,
		Scopes: []string{"identity:read", "profile:read"},
	}
}

func TestSessionAccessClaimsCanonicalRoundTripAndOwnership(t *testing.T) {
	want := sessionAccessClaimsFixture()
	input := want
	input.Scopes = []string{"profile:read", "identity:read"}
	before := slices.Clone(input.Scopes)
	wire, err := encodeSessionAccessClaims(input)
	if err != nil {
		t.Fatal("complete native claims denied", err)
	}
	if !slices.Equal(input.Scopes, before) {
		t.Fatal("encoding reordered borrowed scopes")
	}
	got, err := decodeSessionAccessClaims(wire)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("native claims changed across canonical round trip", err)
	}
	again, err := encodeSessionAccessClaims(got)
	if err != nil || !bytes.Equal(again, wire) {
		t.Fatal("canonical bytes changed on re-encoding", err)
	}
	clear(wire)
	if got.Subject != want.Subject || !slices.Equal(got.Scopes, want.Scopes) {
		t.Fatal("decoded claims retained borrowed wire")
	}
	if bytes.Contains(wire, []byte("owner")) || bytes.Contains(wire, []byte("actor")) || bytes.Contains(wire, []byte("user_id")) {
		t.Fatal("session access claims named the internal user")
	}
	if rendered := fmt.Sprintf("%+v %#v", got, got); strings.Contains(rendered, got.GrantID) {
		t.Fatal("diagnostic formatting disclosed correlated claims")
	}
}

func TestSessionAccessClaimsRejectIncompleteOrOutOfProfileValues(t *testing.T) {
	cases := []struct {
		name   string
		change func(*sessionAccessClaims)
	}{
		{"issuer-missing", func(c *sessionAccessClaims) { c.Issuer = "" }},
		{"issuer-not-selected-origin", func(c *sessionAccessClaims) { c.Issuer += "/" }},
		{"environment-missing", func(c *sessionAccessClaims) { c.Environment = "" }},
		{"audience-missing", func(c *sessionAccessClaims) { c.Audience = "" }},
		{"subject-missing", func(c *sessionAccessClaims) { c.Subject = "" }},
		{"tenant-missing", func(c *sessionAccessClaims) { c.TenantID = "" }},
		{"client-missing", func(c *sessionAccessClaims) { c.ClientID = "" }},
		{"client-version-missing", func(c *sessionAccessClaims) { c.ClientVersion = 0 }},
		{"grant-missing", func(c *sessionAccessClaims) { c.GrantID = "" }},
		{"grant-version-missing", func(c *sessionAccessClaims) { c.GrantVersion = 0 }},
		{"consent-missing", func(c *sessionAccessClaims) { c.ConsentID = "" }},
		{"consent-version-missing", func(c *sessionAccessClaims) { c.ConsentVersion = 0 }},
		{"consent-generation-missing", func(c *sessionAccessClaims) { c.ConsentGeneration = 0 }},
		{"root-session-missing", func(c *sessionAccessClaims) { c.Root.SessionID, c.Parent.SessionID = "", "" }},
		{"root-family-missing", func(c *sessionAccessClaims) { c.Root.FamilyID, c.Parent.FamilyID = "", "" }},
		{"root-session-version-missing", func(c *sessionAccessClaims) { c.Root.SessionVersion, c.Parent.SessionVersion = 0, 0 }},
		{"root-family-version-missing", func(c *sessionAccessClaims) { c.Root.FamilyVersion, c.Parent.FamilyVersion = 0, 0 }},
		{"parent-session-mismatch", func(c *sessionAccessClaims) { c.Parent.SessionID = "other-session-fictional" }},
		{"parent-family-mismatch", func(c *sessionAccessClaims) { c.Parent.FamilyID = "other-family-fictional" }},
		{"parent-session-version-mismatch", func(c *sessionAccessClaims) { c.Parent.SessionVersion++ }},
		{"parent-family-version-mismatch", func(c *sessionAccessClaims) { c.Parent.FamilyVersion++ }},
		{"global-authority-missing", func(c *sessionAccessClaims) { c.Authority.Global = 0 }},
		{"tenant-authority-missing", func(c *sessionAccessClaims) { c.Authority.Tenant = 0 }},
		{"user-authority-missing", func(c *sessionAccessClaims) { c.Authority.User = 0 }},
		{"identifier-authority-missing", func(c *sessionAccessClaims) { c.Authority.Identifier = 0 }},
		{"credential-authority-missing", func(c *sessionAccessClaims) { c.Authority.Credential = 0 }},
		{"authorization-authority-missing", func(c *sessionAccessClaims) { c.Authority.Authorization = 0 }},
		{"session-authority-missing", func(c *sessionAccessClaims) { c.Authority.Session = 0 }},
		{"family-authority-missing", func(c *sessionAccessClaims) { c.Authority.Family = 0 }},
		{"compromise-epoch-missing", func(c *sessionAccessClaims) { c.SigningCompromiseEpoch = 0 }},
		{"compromise-epoch-not-active-issuance", func(c *sessionAccessClaims) { c.SigningCompromiseEpoch = 2 }},
		{"purpose-id-token", func(c *sessionAccessClaims) { c.Purpose = "id_token" }},
		{"issued-at-zero", func(c *sessionAccessClaims) { c.IssuedAt = 0 }},
		{"issued-at-negative", func(c *sessionAccessClaims) { c.IssuedAt = -1 }},
		{"expires-at-zero", func(c *sessionAccessClaims) { c.ExpiresAt = 0 }},
		{"expires-at-negative", func(c *sessionAccessClaims) { c.ExpiresAt = -1 }},
		{"lifetime-zero", func(c *sessionAccessClaims) { c.ExpiresAt = c.IssuedAt }},
		{"lifetime-reversed", func(c *sessionAccessClaims) { c.ExpiresAt = c.IssuedAt - 1 }},
		{"lifetime-over-maximum", func(c *sessionAccessClaims) { c.ExpiresAt++ }},
		{"scopes-missing", func(c *sessionAccessClaims) { c.Scopes = nil }},
		{"scope-duplicate", func(c *sessionAccessClaims) { c.Scopes = []string{"identity:read", "identity:read"} }},
		{"scope-empty", func(c *sessionAccessClaims) { c.Scopes = []string{""} }},
		{"scope-space", func(c *sessionAccessClaims) { c.Scopes = []string{"identity:read profile:read"} }},
		{"scope-quote", func(c *sessionAccessClaims) { c.Scopes = []string{"identity:\"read"} }},
		{"scope-backslash", func(c *sessionAccessClaims) { c.Scopes = []string{"identity:\\read"} }},
		{"scope-overlong", func(c *sessionAccessClaims) { c.Scopes = []string{strings.Repeat("a", 129)} }},
		{"too-many-scopes", func(c *sessionAccessClaims) {
			c.Scopes = make([]string, 17)
			for i := range c.Scopes {
				c.Scopes[i] = fmt.Sprintf("scope-%02d", i)
			}
		}},
		{"scope-total-overlong", func(c *sessionAccessClaims) {
			c.Scopes = make([]string, 9)
			for i := range c.Scopes {
				c.Scopes[i] = fmt.Sprintf("%02d", i) + strings.Repeat("a", 126)
			}
		}},
		{"identity-overlong", func(c *sessionAccessClaims) { c.Subject = strings.Repeat("a", 129) }},
		{"identity-control", func(c *sessionAccessClaims) { c.Subject = "fictional\nsubject" }},
		{"identity-non-ascii", func(c *sessionAccessClaims) { c.Subject = "fictional-\u00e4" }},
		{"audience-overlong", func(c *sessionAccessClaims) { c.Audience = strings.Repeat("a", 2049) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := sessionAccessClaimsFixture()
			tc.change(&input)
			if wire, err := encodeSessionAccessClaims(input); !errors.Is(err, oauth.ErrInvalidRequest) || wire != nil {
				t.Fatal("invalid structural claims encoded without redacted denial")
			}
			wire, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			assertSessionAccessClaimsDenied(t, wire)
		})
	}
}

func TestSessionAccessClaimsRejectNoncanonicalOrOpenJSON(t *testing.T) {
	wire, err := encodeSessionAccessClaims(sessionAccessClaimsFixture())
	if err != nil {
		t.Fatal(err)
	}
	valid := string(wire)
	cases := []struct{ name, wire string }{
		{"empty", ""},
		{"null", "null"},
		{"array", "[]"},
		{"missing", "{}"},
		{"truncated", valid[:len(valid)-1]},
		{"trailing-value", valid + "{}"},
		{"leading-whitespace", " " + valid},
		{"trailing-whitespace", valid + "\n"},
		{"duplicate", strings.Replace(valid, `"purpose":"session_access"`, `"purpose":"session_access","purpose":"session_access"`, 1)},
		{"duplicate-nested", strings.Replace(valid, `"global":7`, `"global":7,"global":7`, 1)},
		{"unknown-custom-claim", valid[:len(valid)-1] + `,"custom_claim":"fictional"}`},
		{"unselected-factor", strings.Replace(valid, `"global":7`, `"factor":1,"global":7`, 1)},
		{"unselected-organization", strings.Replace(valid, `"global":7`, `"organization":1,"global":7`, 1)},
		{"unselected-passkey", strings.Replace(valid, `"global":7`, `"passkey":1,"global":7`, 1)},
		{"unselected-workload", valid[:len(valid)-1] + `,"workload":"fictional"}`},
		{"header-kid-not-claim", valid[:len(valid)-1] + `,"kid":"fictional-key"}`},
		{"case-insensitive-key", strings.Replace(valid, `"iss":`, `"Iss":`, 1)},
		{"escaped-key", strings.Replace(valid, `"iss":`, `"\u0069ss":`, 1)},
		{"fractional-time", strings.Replace(valid, `"iat":1796169600`, `"iat":1796169600.5`, 1)},
		{"numeric-exponent", strings.Replace(valid, `"signing_compromise_epoch":1`, `"signing_compromise_epoch":1e0`, 1)},
		{"version-overflow", strings.Replace(valid, `"global":7`, `"global":18446744073709551616`, 1)},
		{"version-negative", strings.Replace(valid, `"global":7`, `"global":-1`, 1)},
		{"multiple-audiences", strings.Replace(valid, `"aud":"https://resource.example"`, `"aud":["https://resource.example","https://other.example"]`, 1)},
		{"unsorted-scopes", strings.Replace(valid, `["identity:read","profile:read"]`, `["profile:read","identity:read"]`, 1)},
		{"oversized", strings.Repeat(" ", sessionAccessClaimsWireLimit+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { assertSessionAccessClaimsDenied(t, []byte(tc.wire)) })
	}
}

func TestSessionAccessClaimsLifetimeBoundsArePure(t *testing.T) {
	for _, ttl := range []int64{1, 299, 300} {
		t.Run(fmt.Sprint(ttl), func(t *testing.T) {
			input := sessionAccessClaimsFixture()
			// These deliberately historical timestamps establish that this codec
			// makes no current-time or current-authorization decision.
			input.IssuedAt, input.ExpiresAt = 1, 1+ttl
			wire, err := encodeSessionAccessClaims(input)
			if err != nil {
				t.Fatal("valid structural lifetime denied", err)
			}
			got, err := decodeSessionAccessClaims(wire)
			if err != nil || got.IssuedAt != input.IssuedAt || got.ExpiresAt != input.ExpiresAt {
				t.Fatal("codec changed or freshly authorized historical lifetime", err)
			}
		})
	}
}

func assertSessionAccessClaimsDenied(t *testing.T, wire []byte) {
	t.Helper()
	got, err := decodeSessionAccessClaims(wire)
	if !errors.Is(err, oauth.ErrInvalidRequest) || !reflect.DeepEqual(got, sessionAccessClaims{}) {
		t.Fatal("invalid claims returned partial authority or a non-redacted error")
	}
	if err.Error() != oauth.ErrInvalidRequest.Error() {
		t.Fatal("invalid claim details escaped in the public error")
	}
}

// A token from before the fix, or a forged one, that still names the
// internal user as owner or actor is refused by the closed decoder.
func TestSessionAccessClaimsRefuseRawUserClaims(t *testing.T) {
	wire, err := encodeSessionAccessClaims(sessionAccessClaimsFixture())
	if err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]string{
		"owner":           `"owner_id":"user-fictional","owner_kind":"user",`,
		"actor":           `"actor_id":"user-fictional","actor_kind":"user",`,
		"membership-user": `"membership":{"tenant_id":"tenant-fictional","organization_id":"org-fictional","user_id":"user-fictional","organization_version":1,"organization_credential_version":1,"member_version":1,"authorization_version":1},`,
	} {
		legacy := append([]byte("{"+extra), wire[1:]...)
		if _, err := decodeSessionAccessClaims(legacy); err == nil {
			t.Fatal("session access claims accepted a raw user claim", name)
		}
	}
}

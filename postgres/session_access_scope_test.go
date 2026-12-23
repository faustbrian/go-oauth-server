package oauthpostgres

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

func sessionAccessScopeFixture(t *testing.T) (*Store, grantRecord, []string) {
	t.Helper()
	issuer, err := oauth.NewIssuer("https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{identity: [32]byte{1}, config: Config{IntentKey: [32]byte{2}, PolicyID: "scope-policy", Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: "test"}}}
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant:tenant-a"), User: binding("user:tenant-a:user-a"), Identifier: binding("identifier:tenant-a:user-a"), Credential: binding("credential:tenant-a:user-a"), SessionFamily: binding("session_family:tenant-a:family-a"), Session: binding("session:tenant-a:session-a"), Authorization: binding("authorization:tenant-a:user-a")})
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewSession(session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "user-a", Audience: "service-a", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{3}}, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authentication.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant-a", Subject: "user-a", Method: "password", Assurance: authentication.AssuranceSingleFactor, Purpose: "session-issue", Audience: "service-a", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}, IssuedAt: now, LastActivityAt: now})
	if err != nil {
		t.Fatal(err)
	}
	source, err := sessionpg.OriginalSessionFields(original)
	if err != nil {
		t.Fatal(err)
	}
	return store, grantRecord{Tenant: "tenant-a", User: "user-a", ClientID: "client-a", ClientVersion: 1, ClientFingerprint: [32]byte{4}, Source: source, Scopes: []string{"identity:read", "profile"}, Resource: "https://api.example", ConsentID: "consent-a", ConsentGeneration: 1}, []string{"sub", "name"}
}

func TestSessionAccessScopeDigestCanonicalAndInputOwned(t *testing.T) {
	store, grant, claims := sessionAccessScopeFixture(t)
	sourceBefore := fmt.Sprintf("%#v", grant.Source)
	scopesBefore, claimsBefore := slices.Clone(grant.Scopes), slices.Clone(claims)
	first, err := store.sessionAccessScopeDigest(grant, 1, claims)
	if err != nil || first == ([32]byte{}) {
		t.Fatal("complete native scope did not produce commitment", err)
	}
	if fmt.Sprintf("%#v", grant.Source) != sourceBefore || !reflect.DeepEqual(grant.Scopes, scopesBefore) || !reflect.DeepEqual(claims, claimsBefore) {
		t.Fatal("commitment mutated borrowed native inputs")
	}
	slices.Reverse(grant.Source)
	slices.Reverse(grant.Scopes)
	slices.Reverse(claims)
	second, err := store.sessionAccessScopeDigest(grant, 1, claims)
	if err != nil || second != first {
		t.Fatal("set or named-field order changed scope identity", err)
	}
	grant.ID, grant.Version, grant.CreatedAt, grant.ExpiresAt = "allocated-after-intent", 9, time.Now(), time.Now().Add(time.Hour)
	third, err := store.sessionAccessScopeDigest(grant, 1, claims)
	if err != nil || third != first {
		t.Fatal("generated grant identity or observation timestamps changed commitment", err)
	}
}

func TestSessionAccessScopeDigestBindsConfigurationConsentAndSelections(t *testing.T) {
	for _, name := range []string{"configuration", "issuer", "environment", "policy", "key", "client", "client-version", "client-fingerprint", "resource", "consent", "consent-generation", "consent-version", "scopes", "claims"} {
		t.Run(name, func(t *testing.T) {
			store, grant, claims := sessionAccessScopeFixture(t)
			original, err := store.sessionAccessScopeDigest(grant, 1, claims)
			if err != nil {
				t.Fatal("baseline scope denied", err)
			}
			version := uint64(1)
			switch name {
			case "configuration":
				store.identity[0]++
			case "issuer":
				store.config.Protocol.Issuer, _ = oauth.NewIssuer("https://other.example")
			case "environment":
				store.config.Protocol.Environment = "other"
			case "policy":
				store.config.PolicyID = "other"
			case "key":
				store.config.IntentKey[0]++
			case "client":
				grant.ClientID = "client-b"
			case "client-version":
				grant.ClientVersion++
			case "client-fingerprint":
				grant.ClientFingerprint[0]++
			case "resource":
				grant.Resource = "https://other.example"
			case "consent":
				grant.ConsentID = "consent-b"
			case "consent-generation":
				grant.ConsentGeneration++
			case "consent-version":
				version++
			case "scopes":
				grant.Scopes = grant.Scopes[:1]
			case "claims":
				claims = claims[:1]
			}
			changed, err := store.sessionAccessScopeDigest(grant, version, claims)
			if err != nil || changed == original {
				t.Fatal("changed scope dimension reused commitment", err)
			}
		})
	}
}

func TestSessionAccessScopeDigestBindsEveryNativeSourceField(t *testing.T) {
	store, grant, claims := sessionAccessScopeFixture(t)
	original, err := store.sessionAccessScopeDigest(grant, 1, claims)
	if err != nil {
		t.Fatal(err)
	}
	for i, field := range grant.Source {
		t.Run(field.Name, func(t *testing.T) {
			changed := grant
			changed.Source = slices.Clone(grant.Source)
			value := &changed.Source[i].Value
			switch value.Kind {
			case identity.FeatureText:
				value.Text += "-changed"
			case identity.FeatureBytes:
				value.Bytes = slices.Clone(value.Bytes)
				value.Bytes[0] ^= 1
			case identity.FeatureUint64:
				value.Uint64++
			case identity.FeatureInt64:
				value.Int64++
			case identity.FeatureBool:
				value.Bool = !value.Bool
			case identity.FeatureTime:
				value.Time = value.Time.Add(time.Microsecond)
			default:
				t.Fatal("unexpected native field kind")
			}
			digest, err := store.sessionAccessScopeDigest(changed, 1, claims)
			if err == nil && digest == original {
				t.Fatal("changed original session/family/authority field reused commitment")
			}
		})
	}
}

func TestSessionAccessScopeDigestBindsNativeSessionAndSubjectIdentity(t *testing.T) {
	for _, name := range []string{"session", "family", "authority", "tenant", "user"} {
		t.Run(name, func(t *testing.T) {
			store, grant, claims := sessionAccessScopeFixture(t)
			original, err := store.sessionAccessScopeDigest(grant, 1, claims)
			if err != nil {
				t.Fatal(err)
			}
			for i := range grant.Source {
				field := &grant.Source[i]
				switch {
				case name == "session" && (field.Name == "source-session.session.version" || field.Name == "source-session.authority.session.version"):
					field.Value.Uint64++
				case name == "family" && (field.Name == "source-session.family.version" || field.Name == "source-session.authority.family.version"):
					field.Value.Uint64++
				case name == "authority" && field.Name == "source-session.authority.authorization.version":
					field.Value.Uint64++
				case name == "tenant" && field.Name == "source-session.proof.tenant":
					grant.Tenant = "tenant-b"
					field.Value.Text = string(grant.Tenant)
				case name == "user" && field.Name == "source-session.proof.subject":
					grant.User = "user-b"
					field.Value.Text = string(grant.User)
				}
			}
			changed, err := store.sessionAccessScopeDigest(grant, 1, claims)
			if err != nil || changed == original {
				t.Fatal("different complete native identity reused scope commitment", err)
			}
		})
	}
}

func TestSessionAccessScopeDigestPreservesSetFramingAndEmptyClaims(t *testing.T) {
	store, grant, _ := sessionAccessScopeFixture(t)
	withoutClaims, err := store.sessionAccessScopeDigest(grant, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	emptyClaims, err := store.sessionAccessScopeDigest(grant, 1, []string{})
	if err != nil || emptyClaims != withoutClaims {
		t.Fatal("empty claim set changed identity", err)
	}
	grant.Scopes = []string{"a", "bc"}
	first, err := store.sessionAccessScopeDigest(grant, 1, []string{"ab", "c"})
	if err != nil {
		t.Fatal(err)
	}
	grant.Scopes = []string{"ab", "c"}
	second, err := store.sessionAccessScopeDigest(grant, 1, []string{"a", "bc"})
	if err != nil || second == first {
		t.Fatal("scope and claim boundaries collapsed", err)
	}
}

func TestSessionAccessScopeDigestRejectsMalformedWithoutDiagnostics(t *testing.T) {
	for _, name := range []string{"zero-store", "configuration", "intent-key", "issuer", "environment", "policy", "tenant", "user", "client", "client-version", "fingerprint", "resource", "consent", "generation", "version", "empty-source", "missing-source", "duplicate-source", "unknown-source", "source-name", "source-kind", "inactive-union", "empty-scopes", "duplicate-scopes", "scope-space", "scope-quote", "scope-bound", "scopes-bound", "duplicate-claims", "claim-space", "claim-bound", "claims-bound"} {
		t.Run(name, func(t *testing.T) {
			store, grant, claims := sessionAccessScopeFixture(t)
			version := uint64(1)
			switch name {
			case "zero-store":
				store = nil
			case "configuration":
				store.identity = [32]byte{}
			case "intent-key":
				store.config.IntentKey = [32]byte{}
			case "issuer":
				store.config.Protocol.Issuer = oauth.Issuer{}
			case "environment":
				store.config.Protocol.Environment = ""
			case "policy":
				store.config.PolicyID = ""
			case "tenant":
				grant.Tenant = "foreign"
			case "user":
				grant.User = "foreign"
			case "client":
				grant.ClientID = ""
			case "client-version":
				grant.ClientVersion = 0
			case "fingerprint":
				grant.ClientFingerprint = [32]byte{}
			case "resource":
				grant.Resource = ""
			case "consent":
				grant.ConsentID = ""
			case "generation":
				grant.ConsentGeneration = 0
			case "version":
				version = 0
			case "empty-source":
				grant.Source = nil
			case "missing-source":
				grant.Source = grant.Source[1:]
			case "duplicate-source":
				grant.Source = append(grant.Source, grant.Source[0])
			case "unknown-source":
				grant.Source = append(grant.Source, identity.FeatureField{Name: "source-session.unknown", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "private-scope-marker"}})
			case "source-name":
				grant.Source[0].Name = "private-scope-marker!"
			case "source-kind":
				grant.Source[0].Value.Kind = 255
			case "inactive-union":
				grant.Source[0].Value.Bytes = []byte("private-scope-marker")
			case "empty-scopes":
				grant.Scopes = nil
			case "duplicate-scopes":
				grant.Scopes = []string{"profile", "profile"}
			case "scope-space":
				grant.Scopes = []string{"private scope marker"}
			case "scope-quote":
				grant.Scopes = []string{"private\"scope"}
			case "scope-bound":
				grant.Scopes = []string{strings.Repeat("a", 129)}
			case "scopes-bound":
				grant.Scopes = make([]string, 17)
			case "duplicate-claims":
				claims = []string{"sub", "sub"}
			case "claim-space":
				claims = []string{"private scope marker"}
			case "claim-bound":
				claims = []string{strings.Repeat("a", 129)}
			case "claims-bound":
				claims = make([]string, 129)
			}
			digest, err := store.sessionAccessScopeDigest(grant, version, claims)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || digest != ([32]byte{}) {
				t.Fatal("malformed commitment did not return typed invalid input and zero digest")
			}
			for _, format := range []string{"%v", "%+v", "%#v", "%x"} {
				if strings.Contains(fmt.Sprintf(format, err), "private") {
					t.Fatal("error disclosed private field input")
				}
			}
		})
	}
}

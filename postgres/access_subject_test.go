package oauthpostgres

import (
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

func subjectStore(t *testing.T, source AccessSubjectSource, key byte) *Store {
	t.Helper()
	issuer, err := oauth.NewIssuer("https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	return &Store{config: Config{Protocol: oauth.Config{Issuer: issuer, Environment: "test"}, AccessSubjectSource: source, AccessSubjectKey: [32]byte{key}}}
}

// No external sub is ever the raw user ID: the keyed subject is opaque,
// stable and per user, and depends on the dedicated key.
func TestKeyedSubjectIsNeverTheRawUserID(t *testing.T) {
	store := subjectStore(t, AccessSubjectKeyed, 7)
	client := oauth.Client{ID: "web-client"}
	grant := grantRecord{Tenant: "tenant", User: identity.UserID("user-123")}
	keyed, err := (&phase{store: store, client: client}).accessSubjectFor(grant)
	if err != nil || keyed == "user-123" || strings.Contains(keyed, "user-123") || len(keyed) != 43 {
		t.Fatal("keyed access subject is raw or malformed", keyed, err)
	}
	if again, err := store.subjectOf(client, grant, nil); err != nil || again != keyed {
		t.Fatal("introspection subject differs from issuance", again, err)
	}
	other := grant
	other.User = "user-456"
	if subject, _ := store.subjectOf(client, other, nil); subject == keyed {
		t.Fatal("keyed subject collides across users")
	}
	if subject, _ := subjectStore(t, AccessSubjectKeyed, 8).subjectOf(client, grant, nil); subject == keyed {
		t.Fatal("keyed subject does not depend on the dedicated key")
	}
	if subject, err := subjectStore(t, AccessSubjectKeyed, 0).subjectOf(client, grant, nil); err == nil || subject != "" {
		t.Fatal("keyed subject emitted without AccessSubjectKey", subject)
	}
}

// The configured source binds the subject: Projected needs and uses the OIDC
// projection, Keyed refuses one, and projection failures or raw results are
// refused rather than replaced.
func TestSubjectSourceIsBound(t *testing.T) {
	client := oauth.Client{ID: "web-client"}
	grant := grantRecord{Tenant: "tenant", User: "user-123"}
	projected := subjectStore(t, AccessSubjectProjected, 0)
	project := func(in oauth.OIDCClaimsInput) (string, error) { return "projected-" + in.ClientID, nil }
	if subject, err := projected.subjectOf(client, grant, project); err != nil || subject != "projected-web-client" {
		t.Fatal("projected source did not use the projection", subject, err)
	}
	if subject, err := projected.subjectOf(client, grant, nil); !errors.Is(err, oauth.ErrUnavailable) || subject != "" {
		t.Fatal("projected source fell back without a projection", subject, err)
	}
	failing := func(oauth.OIDCClaimsInput) (string, error) { return "", oauth.ErrAccessDenied }
	if subject, err := projected.subjectOf(client, grant, failing); !errors.Is(err, oauth.ErrUnavailable) || subject != "" {
		t.Fatal("projection error was not refused", subject, err)
	}
	raw := func(in oauth.OIDCClaimsInput) (string, error) { return string(in.UserID), nil }
	if subject, err := projected.subjectOf(client, grant, raw); err == nil || subject != "" {
		t.Fatal("a projection returning the raw user ID was emitted", subject)
	}
	if subject, err := subjectStore(t, AccessSubjectKeyed, 7).subjectOf(client, grant, project); !errors.Is(err, oauth.ErrUnavailable) || subject != "" {
		t.Fatal("keyed source accepted a projection", subject, err)
	}
	if subject, err := subjectStore(t, 0, 7).subjectOf(client, grant, nil); err == nil || subject != "" {
		t.Fatal("store without a subject source emitted a subject", subject)
	}
}

// One convention per grant kind, whatever the source: a workload is its
// machine identity and a userless grant its client's namespaced subject.
func TestSubjectConventionsForNonUserGrants(t *testing.T) {
	client := oauth.Client{ID: "web-client"}
	for _, source := range []AccessSubjectSource{AccessSubjectProjected, AccessSubjectKeyed} {
		store := subjectStore(t, source, 7)
		if subject, err := store.subjectOf(client, grantRecord{Workload: &workloadSource{ID: "worker"}}, nil); err != nil || subject != "worker" {
			t.Fatal("workload subject", source, subject, err)
		}
		if subject, err := store.subjectOf(client, grantRecord{Tenant: "tenant"}, nil); err != nil || subject != oauth.ClientSubject("web-client") {
			t.Fatal("userless subject", source, subject, err)
		}
	}
}

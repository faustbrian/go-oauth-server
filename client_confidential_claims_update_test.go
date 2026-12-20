package oauthserver_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestConfidentialClaimsUpdatePreservesOriginalClassAndCeiling(t *testing.T) {
	for _, variant := range []string{"narrow-email", "retain-email", "narrow-profile", "phone-source", "phone-target", "unselected", "public", "pairwise", "device", "outside-ceiling", "uncomposed", "changed-result"} {
		t.Run(variant, func(t *testing.T) {
			sessions, bearer, now, _ := coreSessionFixture(t)
			config := coreConfig(t, now)
			config.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "email", "profile", "phone"})
			claim := "email"
			if variant == "narrow-profile" {
				claim = "profile"
			}
			if variant == "phone-source" || variant == "phone-target" {
				claim = "phone"
			}
			client := config.Clients[0]
			client.ID, client.Public, client.AuthenticationMethod = "managed.abcdefghijklmnopqrstuw", false, "client_secret_basic"
			client.Scopes = []string{claim, "openid"}
			config.ManagedClients = &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: []string{"https://client.example/cb", "https://client.example/new"}, Scopes: config.Scopes, ConfidentialOIDC: true, ConfidentialOIDCUpdates: true, ConfidentialOIDCScopes: slices.Clone(client.Scopes), ConfidentialOIDCClaimsUpdates: true}
			csrf, _ := session.NewCSRFToken()
			key, _ := identity.NewIdempotencyKey([]byte("confidential-claims-update-" + variant))
			r := oauth.ClientUpdateRequest{Management: oauth.ClientManagementRequest{Owner: client.Owner, TenantID: "tenant", Session: bearer, CSRF: csrf, Origin: config.Issuer.String(), Network: "192.0.2.1", RequestKey: key, ClientID: client.ID, Version: client.Version}, Redirects: []string{"https://client.example/new"}, Scopes: []string{"openid"}}
			switch variant {
			case "phone-target":
				r.Scopes = slices.Clone(client.Scopes)
			case "retain-email":
				r.Scopes = slices.Clone(client.Scopes)
			case "unselected":
				config.ManagedClients.ConfidentialOIDCClaimsUpdates = false
			case "public":
				client.Public, client.AuthenticationMethod = true, "none"
			case "pairwise":
				registration, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
				client.SubjectRegistration = &registration
			case "device":
				client.DeviceAuthorization = true
			case "outside-ceiling":
				r.Scopes = []string{"openid", "profile"}
			}
			called := false
			store := confidentialOIDCUpdatingStore{client: client, updatingClientStore: updatingClientStore{update: func(_ context.Context, e oauth.ClientUpdateExecution) (oauth.ClientUpdateResult, error) {
				called = true
				if e.ValidateAt(now) != nil || e.Request.Management.Public || !slices.Equal(e.Request.Scopes, r.Scopes) {
					t.Fatal("lost exact confidential management custody")
				}
				updated := client
				updated.Version++
				updated.Redirects, updated.Scopes = slices.Clone(r.Redirects), slices.Clone(r.Scopes)
				if variant == "changed-result" {
					updated.Public, updated.AuthenticationMethod = true, "none"
				}
				return oauth.ClientUpdateResult{Client: updated, Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted}}, nil
			}}}
			deps := oauth.Dependencies{Sessions: sessions, Store: store, Clients: store, OIDC: publicClaimsExtension{}}
			if variant == "uncomposed" {
				deps.OIDC = nil
			}
			service, err := oauth.NewService(config, deps)
			if err != nil {
				t.Fatal("configuration", err)
			}
			out, err := service.ClientUpdate(context.Background(), r)
			allowed := strings.HasPrefix(variant, "narrow-") || variant == "retain-email"
			if allowed {
				if err != nil || !called || out.Client.Public || out.Client.AuthenticationMethod != "client_secret_basic" || !slices.Equal(out.Client.Scopes, r.Scopes) {
					t.Fatal("selected confidential claims update unavailable", err)
				}
			} else if err == nil || out.Client.ID != "" {
				t.Fatal("unselected or changed confidential profile escaped")
			}
		})
	}
}

func TestConfidentialClaimsUpdateSelectionRequiresExistingCreationAndUpdate(t *testing.T) {
	_, _, now, _ := coreSessionFixture(t)
	c := coreConfig(t, now)
	c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
	p := oauth.ManagedClientPolicy{Owner: c.Clients[0].Owner, TenantID: "tenant", Redirects: c.Clients[0].Redirects, Scopes: c.Scopes, ConfidentialOIDC: true}
	wire, _ := json.Marshal(p)
	if strings.Contains(string(wire), "ConfidentialOIDCClaimsUpdates") {
		t.Fatal("zero selector changed canonical policy bytes")
	}
	p.ConfidentialOIDCClaimsUpdates = true
	c.ManagedClients = &p
	if _, err := c.Validated(); err == nil {
		t.Fatal("claims update without existing update and ceiling")
	}
	p.ConfidentialOIDCUpdates = true
	if _, err := c.Validated(); err == nil {
		t.Fatal("claims update without explicit creation ceiling")
	}
	p.ConfidentialOIDCScopes = []string{"openid", "email"}
	if _, err := c.Validated(); err != nil {
		t.Fatal("selected confidential ceiling rejected", err)
	}
}

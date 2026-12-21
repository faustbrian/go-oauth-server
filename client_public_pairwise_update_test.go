package oauthserver_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// Select through the public configuration wire shape as well as the typed
// caller contract exercised by the configuration test below.
func selectPublicPairwiseUpdates(t *testing.T, policy *oauth.ManagedClientPolicy) {
	t.Helper()
	if err := json.Unmarshal([]byte(`{"PublicPairwiseUpdates":true}`), policy); err != nil {
		t.Fatal(err)
	}
}

func TestPublicPairwiseUpdatePreservesOriginalSubjectAndPublicClass(t *testing.T) {
	for _, variant := range []string{"selected", "unselected", "uncomposed", "confidential-source", "foreign-subject", "claims-source", "claims-replacement", "wrong-request-class", "cross-sector-redirect", "embedded-subject", "changed-subject-result", "missing-subject-result", "confidential-result", "expired"} {
		t.Run(variant, func(t *testing.T) {
			sessions, bearer, now, _ := coreSessionFixture(t)
			config := coreConfig(t, now)
			clock := now
			config.Clock = clockFunc(func() time.Time { return clock })
			config.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "profile", "email", "phone"})
			registration, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
			foreign, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "other-subjects", 1)
			client := config.Clients[0]
			client.ID, client.Scopes, client.SubjectRegistration = "managed.abcdefghijklmnopqrstuw", []string{"openid"}, &registration
			config.ManagedClients = &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: []string{"https://client.example/cb", "https://client.example/new", "https://other.example/cb"}, PostLogoutRedirects: []string{"https://client.example/logout"}, Scopes: config.Scopes, PublicClients: true, PublicOIDC: true, PublicOIDCUpdates: true, PublicPairwiseRegistrations: []oauth.OIDCSubjectRegistration{registration}, ConfidentialOIDC: true, ConfidentialOIDCUpdates: true, PairwiseRegistrations: []oauth.OIDCSubjectRegistration{registration}}
			if variant != "unselected" {
				selectPublicPairwiseUpdates(t, config.ManagedClients)
			}
			csrf, _ := session.NewCSRFToken()
			key, _ := identity.NewIdempotencyKey([]byte("public-pairwise-update-" + variant))
			request := oauth.ClientUpdateRequest{Management: oauth.ClientManagementRequest{Owner: client.Owner, TenantID: "tenant", Session: bearer, CSRF: csrf, Origin: config.Issuer.String(), Network: "192.0.2.1", RequestKey: key, ClientID: client.ID, Version: client.Version, Public: true}, Redirects: []string{"https://client.example/new"}, PostLogoutRedirects: []string{"https://client.example/logout"}, Scopes: []string{"openid"}}
			switch variant {
			case "confidential-source":
				client.Public, client.AuthenticationMethod = false, "client_secret_basic"
			case "foreign-subject":
				client.SubjectRegistration = &foreign
			case "claims-source":
				client.Scopes = []string{"openid", "email"}
			case "claims-replacement":
				request.Scopes = []string{"openid", "email"}
			case "wrong-request-class":
				request.Management.Public = false
			case "cross-sector-redirect":
				request.Redirects = []string{"https://other.example/cb"}
			case "embedded-subject":
				request.Management.SubjectRegistration = &registration
			case "changed-subject-result":
				// Both policies are trusted creation choices. The result still must
				// retain this client's original policy, not switch to the other one.
				config.ManagedClients.PublicPairwiseRegistrations = append(config.ManagedClients.PublicPairwiseRegistrations, foreign)
			}
			called := false
			store := publicOIDCUpdateStore{current: client, updatingClientStore: updatingClientStore{update: func(_ context.Context, execution oauth.ClientUpdateExecution) (oauth.ClientUpdateResult, error) {
				called = true
				if execution.ValidateAt(now) != nil || !execution.Request.Management.Public || execution.Request.Management.SubjectRegistration != nil {
					t.Fatal("original public management custody changed")
				}
				updated := client
				updated.Version++
				updated.Redirects, updated.PostLogoutRedirects = slices.Clone(execution.Request.Redirects), slices.Clone(execution.Request.PostLogoutRedirects)
				switch variant {
				case "changed-subject-result":
					updated.SubjectRegistration = &foreign
				case "missing-subject-result":
					updated.SubjectRegistration = nil
				case "confidential-result":
					updated.Public, updated.AuthenticationMethod = false, "client_secret_basic"
				case "expired":
					clock = now.Add(20 * time.Second)
				}
				return oauth.ClientUpdateResult{Client: updated, Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted}}, nil
			}}}
			deps := oauth.Dependencies{Sessions: sessions, Store: store, Clients: store, OIDC: publicClaimsExtension{}}
			if variant == "uncomposed" {
				deps.OIDC = nil
			}
			service, err := oauth.NewService(config, deps)
			if err != nil {
				t.Fatal(err)
			}
			out, err := service.ClientUpdate(context.Background(), request)
			if variant == "selected" {
				if err != nil || !called || out.Client.SubjectRegistration == nil || *out.Client.SubjectRegistration != registration || !out.Client.Public || out.Client.AuthenticationMethod != "none" || out.Client.Version != client.Version+1 || !slices.Equal(out.Client.Redirects, request.Redirects) || !slices.Equal(out.Client.PostLogoutRedirects, request.PostLogoutRedirects) {
					t.Fatal("selected public pairwise metadata replacement denied or rebound", err)
				}
				return
			}
			if err == nil || out.Client.ID != "" {
				t.Fatal("unselected, mismatched or expired public pairwise update escaped", err)
			}
			resultCase := strings.HasSuffix(variant, "result") || variant == "expired"
			// Invalid current projections are intentionally classified as absent;
			// only a matching native owner can distinguish them from keyed history.
			if variant != "claims-source" && called != resultCase {
				t.Fatal("invalid original request reached mutation, or result fence was not exercised")
			}
		})
	}
}

func TestPublicPairwiseUpdateRequiresExistingSelectionsAndExactSubject(t *testing.T) {
	for _, variant := range []string{"selected", "without-updates", "without-registration", "without-public-oidc", "without-public-clients"} {
		t.Run(variant, func(t *testing.T) {
			config := coreConfig(t, time.Now())
			config.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid"})
			registration, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
			policy := oauth.ManagedClientPolicy{Owner: config.Clients[0].Owner, TenantID: "tenant", Redirects: config.Clients[0].Redirects, Scopes: config.Scopes, PublicClients: true, PublicOIDC: true, PublicOIDCUpdates: true, PublicPairwiseRegistrations: []oauth.OIDCSubjectRegistration{registration}}
			policy.PublicPairwiseUpdates = true
			switch variant {
			case "without-updates":
				policy.PublicOIDCUpdates = false
			case "without-registration":
				policy.PublicPairwiseRegistrations = nil
			case "without-public-oidc":
				policy.PublicOIDC = false
			case "without-public-clients":
				policy.PublicClients = false
			}
			config.ManagedClients = &policy
			_, err := config.Validated()
			if variant == "selected" {
				if err != nil {
					t.Fatal(err)
				}
				client := config.Clients[0]
				client.Scopes, client.SubjectRegistration = []string{"openid"}, &registration
				if !policy.AllowsMetadataReplacement(client, []string{"openid"}) {
					t.Fatal("selected exact pairwise metadata replacement denied")
				}
				return
			}
			if !errors.Is(err, oauth.ErrInvalidRequest) {
				t.Fatal("public pairwise updates constructed without prerequisite selection", err)
			}
		})
	}
}

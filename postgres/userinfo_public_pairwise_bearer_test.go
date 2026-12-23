package oauthpostgres

import (
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
)

func TestPublicPairwiseBearerUserInfoRequiresExactRegisteredPublicAuthority(t *testing.T) {
	owner, _ := oauth.NewPlatformOwner("platform")
	registered, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	foreign, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "foreign-subjects", 1)
	client := oauth.Client{ID: "managed.abcdefghijklmnopqrstuw", Owner: owner, Version: 1, Public: true, AuthenticationMethod: "none", Resource: "https://api.example", Redirects: []string{"https://client.example/cb"}, Scopes: []string{"openid"}, SubjectRegistration: &registered}
	profile := bearerUserInfoPublicPairwise
	for _, variant := range []string{"selected", "default-public", "old-public", "old-confidential", "foreign-registration", "missing-selection", "native-public-disabled", "managed-public-disabled", "oidc-disabled", "basic", "confidential", "static", "device", "claims-client", "claims-grant"} {
		t.Run(variant, func(t *testing.T) {
			candidate := client
			grant := []string{"openid"}
			store := Store{bearerUserInfo: profile, config: Config{PublicClients: true, Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, PublicClients: true, PublicOIDC: true, PublicPairwiseRegistrations: []oauth.OIDCSubjectRegistration{registered}, ConfidentialOIDC: true, PairwiseRegistrations: []oauth.OIDCSubjectRegistration{registered}}}}}
			switch variant {
			case "default-public":
				candidate.SubjectRegistration = nil
			case "old-public":
				store.bearerUserInfo = bearerUserInfoPublic
			case "old-confidential":
				store.bearerUserInfo = bearerUserInfoPairwise
			case "foreign-registration":
				candidate.SubjectRegistration = &foreign
			case "missing-selection":
				store.config.Protocol.ManagedClients.PublicPairwiseRegistrations = nil
			case "native-public-disabled":
				store.config.PublicClients = false
			case "managed-public-disabled":
				store.config.Protocol.ManagedClients.PublicClients = false
			case "oidc-disabled":
				store.config.Protocol.ManagedClients.PublicOIDC = false
			case "basic":
				candidate.AuthenticationMethod = "client_secret_basic"
			case "confidential":
				candidate.Public, candidate.AuthenticationMethod = false, "client_secret_basic"
			case "static":
				candidate.ID = "static-web"
			case "device":
				candidate.DeviceAuthorization = true
			case "claims-client":
				candidate.Scopes = []string{"openid", "email"}
			case "claims-grant":
				grant = []string{"openid", "email"}
			}
			want := variant == "selected" || variant == "default-public"
			if got := store.bearerUserInfoGrant(candidate, grant); got != want {
				t.Fatalf("public pairwise bearer eligibility = %t, want %t", got, want)
			}
		})
	}
}

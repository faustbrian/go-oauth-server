package oauthpostgres

import (
	"encoding/json"
	"errors"
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
)

func TestPublicPairwiseMetadataReplacementRetainsNativeRegistrationAndPolicy(t *testing.T) {
	store, execution, id := cursorReadFixture()
	store.config.Protocol.Resource = "https://api.example"
	store.config.PublicClients = true
	policy := store.config.Protocol.ManagedClients
	policy.PublicClients, policy.PublicOIDC, policy.PublicOIDCUpdates = true, true, true
	registration, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	policy.PublicPairwiseRegistrations = []oauth.OIDCSubjectRegistration{registration}
	client := oauth.Client{ID: id, Owner: execution.Request.Owner, Version: 1, Public: true, AuthenticationMethod: "none", Resource: store.config.Protocol.Resource, Redirects: policy.Redirects, Scopes: []string{"openid"}, SubjectRegistration: &registration}
	replacement := &clientReplacement{Redirects: []string{"https://client.example/new"}, Scopes: []string{"openid"}}
	policy.Redirects = append(policy.Redirects, replacement.Redirects...)
	originalIdentity := store.managementPolicy()
	if out, err := store.updatedClient(client, replacement); !errors.Is(err, oauth.ErrAccessDenied) || out.ID != "" {
		t.Fatal("creation-only native policy admitted public pairwise replacement", err)
	}
	// This public wire selector makes the pre-pin dependency fail on behavior,
	// rather than stopping at an undefined Go field during compilation.
	if err := json.Unmarshal([]byte(`{"PublicPairwiseUpdates":true}`), policy); err != nil {
		t.Fatal(err)
	}
	updated, err := store.updatedClient(client, replacement)
	if err != nil || updated.Version != 2 || !updated.Public || updated.AuthenticationMethod != "none" || updated.SubjectRegistration == nil || *updated.SubjectRegistration != registration || updated.Owner != client.Owner || updated.Resource != client.Resource {
		t.Fatal("selected native public pairwise replacement denied or rebound", err)
	}
	if store.managementPolicy() != originalIdentity {
		t.Fatal("update-only selection changed original native preparation identity")
	}
	foreign, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "foreign", 1)
	for _, variant := range []string{"foreign-subject", "wrong-class", "basic", "sector", "claims"} {
		t.Run(variant, func(t *testing.T) {
			current, target := client, *replacement
			switch variant {
			case "foreign-subject":
				current.SubjectRegistration = &foreign
			case "wrong-class":
				current.Public, current.AuthenticationMethod = false, "client_secret_basic"
			case "basic":
				current.AuthenticationMethod = "client_secret_basic"
			case "sector":
				target.Redirects = []string{"https://foreign.example/cb"}
			case "claims":
				target.Scopes = []string{"openid", "email"}
			}
			if out, err := store.updatedClient(current, &target); err == nil || out.ID != "" {
				t.Fatal("native public pairwise replacement changed immutable class or subject", err)
			}
		})
	}
}

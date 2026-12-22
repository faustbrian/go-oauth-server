package oauthserver_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func protectedResourcePolicy(t *testing.T) oauth.ResourceVerificationConfig {
	t.Helper()
	issuer, err := oauth.NewIssuer("https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeCatalog([]string{"identity:write", "identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	return oauth.ResourceVerificationConfig{Issuer: issuer, Environment: "test", TenantID: "tenant", ClientID: "client", ClientVersion: 1, Resource: "https://resource.example", Scopes: scopes, Clock: clockFunc(time.Now), MaximumDuration: time.Second}
}

// The document is the exact verification policy: resource, issuer and the
// sorted scope catalog the verifier enforces, header bearer only.
func TestProtectedResourceMetadataProjectsVerificationPolicy(t *testing.T) {
	c := protectedResourcePolicy(t)
	want := oauth.ProtectedResourceMetadata{Resource: "https://resource.example", AuthorizationServers: []string{"https://issuer.example"}, ScopesSupported: []string{"identity:read", "identity:write"}, BearerMethodsSupported: []string{"header"}}
	direct, err := c.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{})
	if err != nil || !reflect.DeepEqual(direct.Metadata, want) {
		t.Fatal("policy projection", err, direct.Metadata)
	}
	verifier, err := oauth.NewResourceVerifier(c, resourceReader(func(context.Context, string) (oauth.ResourceAccessProjection, error) {
		t.Fatal("metadata read an access token")
		return oauth.ResourceAccessProjection{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	served, err := verifier.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{})
	if err != nil || !reflect.DeepEqual(served.Metadata, want) {
		t.Fatal("verifier projection", err)
	}
	served.Metadata.ScopesSupported[0] = "caller-mutation"
	served.Metadata.AuthorizationServers[0] = "https://attacker.example"
	again, err := verifier.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{})
	if err != nil || !reflect.DeepEqual(again.Metadata, want) {
		t.Fatal("caller mutation changed later metadata")
	}
	wire, err := json.Marshal(again.Metadata)
	if err != nil || string(wire) != `{"resource":"https://resource.example","authorization_servers":["https://issuer.example"],"scopes_supported":["identity:read","identity:write"],"bearer_methods_supported":["header"]}` {
		t.Fatal("RFC 9728 member names changed", string(wire))
	}
}

// Path-bearing or non-HTTPS origins, OIDC scopes and incomplete policy never
// produce metadata; a done context keeps its error.
func TestProtectedResourceMetadataRejectsInvalidPolicy(t *testing.T) {
	// An OAuth-only catalog either refuses openid outright or the policy does.
	openid, err := oauth.NewScopeCatalog([]string{"openid"})
	if err == nil {
		withOIDC := protectedResourcePolicy(t)
		withOIDC.Scopes = openid
		if out, err := withOIDC.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{}); !errors.Is(err, oauth.ErrInvalidRequest) || out.Metadata.Resource != "" {
			t.Fatal("OIDC scope advertised for an OAuth resource", err)
		}
	}
	for name, change := range map[string]func(*oauth.ResourceVerificationConfig){
		"path resource":  func(c *oauth.ResourceVerificationConfig) { c.Resource = "https://resource.example/api" },
		"http resource":  func(c *oauth.ResourceVerificationConfig) { c.Resource = "http://resource.example" },
		"query resource": func(c *oauth.ResourceVerificationConfig) { c.Resource = "https://resource.example?x=1" },
		"no scopes":      func(c *oauth.ResourceVerificationConfig) { c.Scopes = oauth.ScopeCatalog{} },
		"zero issuer":    func(c *oauth.ResourceVerificationConfig) { c.Issuer = oauth.Issuer{} },
	} {
		c := protectedResourcePolicy(t)
		change(&c)
		if out, err := c.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{}); !errors.Is(err, oauth.ErrInvalidRequest) || out.Metadata.Resource != "" {
			t.Fatal("invalid policy produced metadata", name, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := protectedResourcePolicy(t).ProtectedResourceMetadata(ctx, oauth.ProtectedResourceMetadataRequest{}); !errors.Is(err, context.Canceled) || out.Metadata.Resource != "" {
		t.Fatal("cancellation lost", err)
	}
	var nilVerifier *oauth.ResourceVerifier
	if _, err := nilVerifier.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{}); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("nil verifier", err)
	}
}

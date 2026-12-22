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

func protectedResourceVerifier(t *testing.T, c oauth.ResourceVerificationConfig) (*oauth.ResourceVerifier, error) {
	t.Helper()
	return oauth.NewResourceVerifier(c, resourceReader(func(context.Context, string) (oauth.ResourceAccessProjection, error) {
		t.Fatal("metadata read an access token")
		return oauth.ResourceAccessProjection{}, nil
	}))
}

// The document is the verifier's exact policy: resource, issuer and the
// sorted scope catalog it enforces, header bearer only.
func TestProtectedResourceMetadataProjectsVerifierPolicy(t *testing.T) {
	verifier, err := protectedResourceVerifier(t, protectedResourcePolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	want := oauth.ProtectedResourceMetadata{Resource: "https://resource.example", AuthorizationServers: []string{"https://issuer.example"}, ScopesSupported: []string{"identity:read", "identity:write"}, BearerMethodsSupported: []string{"header"}}
	served, err := verifier.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{})
	if err != nil || !reflect.DeepEqual(served.Metadata, want) {
		t.Fatal("verifier projection", err, served.Metadata)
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
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := verifier.ProtectedResourceMetadata(ctx, oauth.ProtectedResourceMetadataRequest{}); !errors.Is(err, context.Canceled) || out.Metadata.Resource != "" {
		t.Fatal("cancellation lost", err)
	}
	var nilVerifier *oauth.ResourceVerifier
	if _, err := nilVerifier.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{}); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("nil verifier", err)
	}
}

// Session access tokens come from the private exchange, so that verifier must
// not point clients at the configured authorization server.
func TestProtectedResourceMetadataDeniesSessionAccessVerifier(t *testing.T) {
	private, err := oauth.NewSessionAccessResourceVerifier(protectedResourcePolicy(t), sessionAccessReader(func(context.Context, string) (oauth.ResourceAccessProjection, error) {
		t.Fatal("metadata read a session access token")
		return oauth.ResourceAccessProjection{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := private.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{}); !errors.Is(err, oauth.ErrInvalidRequest) || out.Metadata.Resource != "" || out.Metadata.AuthorizationServers != nil {
		t.Fatal("session access verifier published authorization-server metadata", err)
	}
}

// Non-canonical, path-bearing or non-HTTPS resources and OIDC scopes never
// reach a verifier, so no metadata can describe them.
func TestProtectedResourceMetadataRequiresCanonicalOAuthPolicy(t *testing.T) {
	if _, err := oauth.NewScopeCatalog([]string{"openid"}); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("OAuth-only scope catalog accepted openid", err)
	}
	openid, err := oauth.NewOIDCScopeCatalog([]string{"openid"})
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*oauth.ResourceVerificationConfig){
		"oidc scopes":    func(c *oauth.ResourceVerificationConfig) { c.Scopes = openid },
		"uppercase host": func(c *oauth.ResourceVerificationConfig) { c.Resource = "https://Resource.example" },
		"default port":   func(c *oauth.ResourceVerificationConfig) { c.Resource = "https://resource.example:443" },
		"path resource":  func(c *oauth.ResourceVerificationConfig) { c.Resource = "https://resource.example/api" },
		"http resource":  func(c *oauth.ResourceVerificationConfig) { c.Resource = "http://resource.example" },
		"query resource": func(c *oauth.ResourceVerificationConfig) { c.Resource = "https://resource.example?x=1" },
		"no scopes":      func(c *oauth.ResourceVerificationConfig) { c.Scopes = oauth.ScopeCatalog{} },
	} {
		c := protectedResourcePolicy(t)
		change(&c)
		if verifier, err := protectedResourceVerifier(t, c); !errors.Is(err, oauth.ErrInvalidRequest) || verifier != nil {
			t.Fatal("invalid resource policy accepted", name, err)
		}
	}
	nonDefault := protectedResourcePolicy(t)
	nonDefault.Resource = "https://resource.example:8443"
	verifier, err := protectedResourceVerifier(t, nonDefault)
	if err != nil {
		t.Fatal("explicit non-default port rejected", err)
	}
	if out, err := verifier.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{}); err != nil || out.Metadata.Resource != "https://resource.example:8443" {
		t.Fatal("non-default port resource changed", err)
	}
}

//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	"golang.org/x/oauth2"
)

func TestNativeConfidentialDownscopedRefreshIndependentConsumer(t *testing.T) {
	f := passwordFixture(t)
	enableConsentManagement(t, &f)
	client, secret, basic := addConfiguredConfidentialClient(t, &f)
	f.oauth.Protocol.OwningClientIntrospection = true
	service, err := oauthpostgres.NewService(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	browserToken, err := session.ParseToken(f.browser.Token())
	if err != nil {
		t.Fatal(err)
	}
	browserCredential, err := session.NewCredential(session.CredentialCookie, browserToken)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := f.sessions.Get(f.ctx, session.GetRequest{TenantID: f.tenant, Credential: browserCredential})
	if err != nil || !observed.Authenticated {
		t.Fatal("original browser did not authenticate against native session owner", err)
	}
	bindings, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal("original authenticated human bindings unavailable", err)
	}
	endpoint := f.oauth.Protocol.Issuer.String() + "/oauth2/token"
	transport := &discoveryConsumerTransport{f: f, service: service, endpoints: oauth.DiscoveryConfig{TokenEndpoint: endpoint}}
	ctx := context.WithValue(f.ctx, oauth2.HTTPClient, &http.Client{Transport: transport, Timeout: 5 * time.Second})
	consumer := oauth2.Config{ClientID: client.ID, ClientSecret: secret, RedirectURL: client.Redirects[0], Scopes: []string{"identity:read", "identity:write"}, Endpoint: oauth2.Endpoint{TokenURL: endpoint, AuthStyle: oauth2.AuthStyleInHeader}}
	code, proof := confidentialCodeScopes(t, f, service, client, consumer.Scopes)
	original, err := consumer.Exchange(ctx, code, oauth2.VerifierOption(proof))
	if err != nil || original.AccessToken == "" || original.RefreshToken == "" || original.Extra("scope") != "identity:read identity:write" || original.Extra("resource") != client.Resource {
		t.Fatal("independent Basic/S256 consumer did not obtain exact original grant", err)
	}
	otherCode, otherProof := confidentialCodeScopes(t, f, service, client, consumer.Scopes)
	unrelated, err := consumer.Exchange(ctx, otherCode, oauth2.VerifierOption(otherProof))
	if err != nil {
		t.Fatal("independent unrelated-family control could not exchange", err)
	}
	request := oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: client.ID, ClientAuthentication: basic, RefreshToken: original.RefreshToken, Resource: client.Resource, Scopes: []string{"identity:read"}, Network: "192.0.2.1"}
	narrowed, err := service.Token(f.ctx, request)
	if err != nil || narrowed.Outcome != identity.CommitOutcomeCommitted || narrowed.Replayed || !slices.Equal(narrowed.Scopes, request.Scopes) || narrowed.Resource != client.Resource {
		t.Fatal("explicit native refresh did not narrow the existing human grant", err)
	}
	access, err := narrowed.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := narrowed.RefreshToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	var parent, successor, root, owner, tenant, caller, audience string
	var bounded bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.artifact_id,r.artifact_id,g.grant_id,g.user_id,g.tenant_id,g.client_id,g.resource,a.expires_at<=g.expires_at AND r.expires_at<=g.expires_at AND r.parent_artifact_id=p.artifact_id AND p.state='consumed' AND p.consumed_by=a.issued_by AND p.kind=4 AND code.kind=2 AND code.state='consumed' AND code.consumed_by=p.issued_by FROM oauth_store.artifacts a JOIN oauth_store.grants g USING(grant_id) JOIN oauth_store.artifacts r ON r.issued_by=a.issued_by AND r.kind=4 AND r.grant_id=g.grant_id JOIN oauth_store.artifacts p ON p.artifact_id=a.parent_artifact_id AND p.grant_id=g.grant_id JOIN oauth_store.artifacts code ON code.artifact_id=p.parent_artifact_id AND code.grant_id=g.grant_id WHERE a.issued_by=$1 AND a.kind=3`, string(narrowed.CommandID)).Scan(&parent, &successor, &root, &owner, &tenant, &caller, &audience, &bounded); err != nil || parent == "" || successor == "" || root == "" || owner != string(bindings.UserID) || tenant != string(bindings.TenantID) || caller != client.ID || audience != client.Resource || !bounded {
		t.Fatal("narrowing lost real parent, human owner, tenant, caller, audience or original lifetime", err)
	}
	var humanAudits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM audit.records WHERE action='identity.oauth_server.rotate_refresh' AND outcome=1 AND actor_kind=$1 AND actor_id=$2`, int16(audit.ActorHuman), string(bindings.UserID)).Scan(&humanAudits); err != nil || humanAudits != 1 {
		t.Fatal("Basic caller replaced the actual human actor", err)
	}
	verifier, err := oauthpostgres.NewResourceVerifier(f.pool, f.oauth, f.keys, resourcePolicy(f, client))
	if err != nil {
		t.Fatal(err)
	}
	principal, err := verifier.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: access, Scope: "identity:read"})
	if err != nil || principal.Subject() != bindings.UserID || principal.TenantID() != bindings.TenantID || principal.Resource() != client.Resource || principal.RequireScope("identity:read") != nil {
		t.Fatal("narrowed access did not preserve the exact scope-bound human principal", err)
	}
	if denied, err := verifier.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: access, Scope: "identity:write"}); !errors.Is(err, oauth.ErrInvalidScope) || denied.Subject() != "" {
		t.Fatal("resource verification restored the removed scope", err)
	}
	foreignPolicy := resourcePolicy(f, client)
	foreignPolicy.TenantID = "foreign"
	foreignVerifier, err := oauthpostgres.NewResourceVerifier(f.pool, f.oauth, f.keys, foreignPolicy)
	if err != nil {
		t.Fatal(err)
	}
	requireInvalidResource(t, foreignVerifier, f.ctx, access)
	var effects int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM oauth_store.effects`).Scan(&effects); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"scope", "audience", "client-authentication"} {
		t.Run(variant, func(t *testing.T) {
			denied := request
			denied.RefreshToken = refresh
			switch variant {
			case "scope":
				denied.Scopes = consumer.Scopes
			case "audience":
				denied.Resource = "https://foreign.example"
			case "client-authentication":
				denied.ClientAuthentication = oauth.ClientAuthentication{}
			}
			out, err := service.Token(f.ctx, denied)
			if err == nil || out.AccessToken != (oauth.Token{}) || out.RefreshToken != (oauth.Token{}) || out.IDToken != (oauth.IDToken{}) {
				t.Fatal("rejected refresh returned authority or fresh credential", err)
			}
			var after int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM oauth_store.effects`).Scan(&after); err != nil || after != effects {
				t.Fatal("denied refresh consumed or revoked the original family", err)
			}
		})
	}
	// An ordinary OAuth client sends no scope with its automatic refresh. Even
	// its broader configured scope set cannot restore removed native authority.
	rebuilt, err := oauthpostgres.NewService(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	transport.service = rebuilt
	next, err := consumer.TokenSource(ctx, &oauth2.Token{AccessToken: access, RefreshToken: refresh, Expiry: time.Now().Add(-time.Minute)}).Token()
	if err != nil || next.AccessToken == "" || next.RefreshToken == "" || next.RefreshToken == refresh || next.Extra("scope") != "identity:read" || next.Extra("resource") != client.Resource {
		t.Fatal("reconstructed native service or independent refresh restored removed scopes", err)
	}
	var immediateDescendants int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM oauth_store.artifacts a JOIN oauth_store.artifacts p ON p.artifact_id=a.parent_artifact_id AND p.grant_id=a.grant_id WHERE p.artifact_id=$1 AND a.grant_id=$2 AND p.state='consumed' AND p.consumed_by=a.issued_by AND a.state='active' AND a.kind IN(3,4) AND a.payload->'Scopes'='["identity:read"]'::jsonb`, successor, root).Scan(&immediateDescendants); err != nil || immediateDescendants != 2 {
		t.Fatal("independent refresh did not retain the exact narrowed parent and root", err)
	}
	current, err := rebuilt.Introspect(f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: next.AccessToken})
	if err != nil || !current.Active || current.Subject != string(bindings.UserID) || current.ClientID != client.ID || current.Resource != client.Resource || !slices.Equal(current.Scopes, []string{"identity:read"}) {
		t.Fatal("independent successor did not retain original human, caller and narrowed resource authority", err)
	}
	// Correct reuse of the spent parent must withdraw the same durable family,
	// including the successor issued by the reconstructed owner.
	if out, err := rebuilt.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: client.ID, ClientAuthentication: basic, RefreshToken: refresh, Network: "192.0.2.1"}); !errors.Is(err, oauth.ErrInvalidGrant) || out.AccessToken != (oauth.Token{}) || out.RefreshToken != (oauth.Token{}) {
		t.Fatal("spent refresh parent did not fail closed", err)
	}
	requireInactiveIntrospection(t, rebuilt, f.ctx, oauth.IntrospectRequest{ClientID: client.ID, ClientAuthentication: basic, Token: next.AccessToken})
	requireInvalidResource(t, verifier, f.ctx, next.AccessToken)
	next.Expiry = time.Now().Add(-time.Minute)
	if _, err := consumer.TokenSource(ctx, next).Token(); err == nil {
		t.Fatal("independent consumer refreshed a withdrawn descendant")
	}
	unrelated.Expiry = time.Now().Add(-time.Minute)
	if _, err := consumer.TokenSource(ctx, unrelated).Token(); err != nil {
		t.Fatal("replay withdrawal crossed into an unrelated original grant", err)
	}
}

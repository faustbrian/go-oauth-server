//go:build integration && oauthflow

package oauthpostgres_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	op "github.com/faustbrian/go-oauth-server/oidc"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func TestNativeManagedPublicProfileBearerUserInfoMatchesIndependentTokenSubjectAndCurrentProfile(t *testing.T) {
	f := profilePasswordFixture(t, false)
	signer, subjectKey := managedOIDCFixture(t, &f, false)
	installManagedPublicUserInfoBearer(t, f)
	configureManagedConfidentialProfile(&f)
	f.oauth.Protocol.ManagedClients.ConfidentialOIDC = false
	f.oauth.Protocol.ManagedClients.PublicOIDC = true
	f.oauth.Protocol.ManagedClients.PublicOIDCScopes = []string{"openid", "profile"}
	for _, tc := range []struct {
		name   string
		change func(*oauthpostgres.Config)
	}{
		{name: "unset public profile ceiling", change: func(c *oauthpostgres.Config) { c.Protocol.ManagedClients.PublicOIDCScopes = nil }},
		{name: "wider public profile ceiling", change: func(c *oauthpostgres.Config) {
			c.Protocol.ManagedClients.PublicOIDCScopes = []string{"email", "openid", "profile"}
		}},
		{name: "openid only catalog", change: func(c *oauthpostgres.Config) {
			c.Protocol.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid"})
			c.ProfileUserInfo = nil
		}},
		{name: "wider catalog", change: func(c *oauthpostgres.Config) {
			c.Protocol.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"email", "openid", "profile"})
		}},
		{name: "missing profile owner", change: func(c *oauthpostgres.Config) { c.ProfileUserInfo = nil }},
		{name: "native public clients disabled", change: func(c *oauthpostgres.Config) { c.PublicClients = false }},
		{name: "managed public clients disabled", change: func(c *oauthpostgres.Config) { c.Protocol.ManagedClients.PublicClients = false }},
		{name: "managed public OIDC disabled", change: func(c *oauthpostgres.Config) { c.Protocol.ManagedClients.PublicOIDC = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := f.oauth
			managed := *candidate.Protocol.ManagedClients
			candidate.Protocol.ManagedClients = &managed
			tc.change(&candidate)
			if store, err := oauthpostgres.NewPublicProfileBearerUserInfoStore(f.pool, candidate, f.keys); !errors.Is(err, oauth.ErrInvalidRequest) || store != nil {
				t.Fatal("public profile bearer constructor accepted an unselected configuration", err)
			}
		})
	}
	if store, err := oauthpostgres.NewPublicBearerUserInfoStore(f.pool, f.oauth, f.keys); !errors.Is(err, oauth.ErrInvalidRequest) || store != nil {
		t.Fatal("the existing public openid-only constructor acquired profile behavior", err)
	}
	if store, err := oauthpostgres.NewPublicEmailBearerUserInfoStore(f.pool, f.oauth, f.keys); !errors.Is(err, oauth.ErrInvalidRequest) || store != nil {
		t.Fatal("the public email constructor acquired profile behavior", err)
	}
	compose := func() (*oauth.Service, *op.Service) {
		t.Helper()
		store, err := oauthpostgres.NewPublicProfileBearerUserInfoStore(f.pool, f.oauth, f.keys)
		if err != nil {
			t.Fatal("native managed public profile bearer composition failed", err)
		}
		core, err := oauth.NewService(f.oauth.Protocol, oauth.Dependencies{Sessions: f.sessions, Store: store, Clients: store})
		if err != nil {
			t.Fatal(err)
		}
		issuer := f.oauth.Protocol.Issuer.String()
		child, err := op.NewService(op.Config{Issuer: f.oauth.Protocol.Issuer, JWKSURI: issuer + "/oauth2/jwks", UserInfoEndpoint: issuer + "/oauth2/userinfo", Signing: signer, SubjectKey: subjectKey, Clock: clock.System{}, MaximumDuration: 4 * time.Second, ProfileUserInfo: true}, core)
		if err != nil {
			t.Fatal(err)
		}
		service, err := core.WithOIDC(child)
		if err != nil {
			t.Fatal(err)
		}
		return service, child
	}
	service, child := compose()
	request := clientCreateRequest(t, f, "managed-public-profile-bearer")
	request.Public, request.Scopes = true, []string{"openid", "profile"}
	created, err := service.ClientCreate(f.ctx, request)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || !created.Client.Public || created.Client.AuthenticationMethod != "none" || created.Client.SubjectRegistration != nil || !slices.Equal(created.Client.Scopes, request.Scopes) {
		t.Fatal("genuine manager did not commit the default-subject public profile registration", err)
	}
	if _, err := created.Secret.Reveal(); err == nil {
		t.Fatal("public profile registration disclosed a client secret")
	}
	consumer := newManagedClaimsRP(t, f, service, child, created.Client)
	token, verified := consumer.issue(t, request.Scopes, "public-profile-bearer-consented")
	if token.AccessToken == "" || token.RefreshToken == "" || !time.Now().Before(token.Expiry) {
		t.Fatal("secretless public profile S256 exchange omitted current access or refresh custody")
	}
	var idClaims map[string]json.RawMessage
	if err := verified.Claims(&idClaims); err != nil || idClaims["name"] != nil {
		t.Fatal("profile consent disclosed the display name in the independently verified ID token", err)
	}
	assertProfile := func(current *oauth.Service, oidc *op.Service, access, name string) {
		t.Helper()
		source, err := current.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access})
		if err != nil || source.ClientID != created.Client.ID || source.ExpectedSubject != verified.Subject || !slices.Equal(source.Scopes, request.Scopes) || !time.Now().Before(source.ExpiresAt) {
			t.Fatal("public profile bearer lost its live owner, exact grant or independently verified subject", err)
		}
		info, err := oidc.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access})
		if err != nil || info != (op.UserInfo{Subject: verified.Subject, Name: name}) {
			t.Fatal("public bearer UserInfo lost the independent token subject or current selected display name", err)
		}
		serialized, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]json.RawMessage
		if err := json.Unmarshal(serialized, &claims); err != nil {
			t.Fatal(err)
		}
		var subject string
		if err := json.Unmarshal(claims["sub"], &subject); err != nil || subject != verified.Subject {
			t.Fatal("public bearer UserInfo serialization lost the independently verified subject", err)
		}
		if name == "" {
			if len(claims) != 1 || claims["name"] != nil {
				t.Fatal("public bearer UserInfo serialized an absent optional display name")
			}
			return
		}
		var currentName string
		if err := json.Unmarshal(claims["name"], &currentName); err != nil || currentName != name || len(claims) != 2 {
			t.Fatal("public bearer UserInfo disclosed claims beyond sub and current selected display name", err)
		}
	}
	assertProfile(service, child, token.AccessToken, "")
	mutateNativeProfile(t, f, "Current public display name")
	assertProfile(service, child, token.AccessToken, "Current public display name")
	mutateNativeProfile(t, f, "Updated public display name")
	assertProfile(service, child, token.AccessToken, "Updated public display name")
	fresh, freshChild := compose()
	assertProfile(fresh, freshChild, token.AccessToken, "Updated public display name")
	rotated, err := fresh.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: created.Client.ID, RefreshToken: token.RefreshToken, Network: "192.0.2.1"})
	if err != nil || rotated.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("reconstructed public profile service could not refresh without a secret", err)
	}
	access, err := rotated.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	assertProfile(fresh, freshChild, access, "Updated public display name")
	revokedToken, _ := consumer.issue(t, request.Scopes, "public-profile-bearer-revoked-grant")
	assertProfile(fresh, freshChild, revokedToken.AccessToken, "Updated public display name")
	revoked, err := fresh.Revoke(f.ctx, oauth.RevokeRequest{ClientID: created.Client.ID, Token: revokedToken.RefreshToken, Hint: oauth.TokenRefresh, Network: "192.0.2.1"})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("ordinary secretless public profile grant revocation failed", err)
	}
	if info, err := freshChild.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: revokedToken.AccessToken}); !errors.Is(err, oauth.ErrAccessDenied) || info != (op.UserInfo{}) {
		t.Fatal("revoked public profile grant left bearer-only UserInfo available", err)
	}
	if !time.Now().Before(revokedToken.Expiry) {
		t.Fatal("public profile access expired before grant-revocation denial could be established")
	}
	narrowedToken, narrowed := consumer.issue(t, []string{"openid"}, "public-profile-bearer-openid-only")
	if narrowed.Subject != verified.Subject {
		t.Fatal("narrower public profile consent changed the same client's default subject")
	}
	if info, err := freshChild.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: narrowedToken.AccessToken}); err != nil || info != (op.UserInfo{Subject: verified.Subject}) {
		t.Fatal("openid-only public bearer grant disclosed a profile or lost its subject", err)
	}
	list := ownConsentCommand(t, f, oauth.ConsentEnumerate, "", 0).Input()
	list.Limit = 10
	command, err := oauth.NewConsentCommand(list)
	if err != nil {
		t.Fatal(err)
	}
	consents, err := fresh.ConsentList(f.ctx, oauth.ConsentListRequest{Consent: command})
	if err != nil || len(consents.Page.Items()) != 1 || consents.NextCursor.String() != "" {
		t.Fatal("own-consent list did not retain the exact managed public approval", err)
	}
	consent := consents.Page.Items()[0]
	if consent.ClientID() != created.Client.ID || !slices.Equal(consent.Scopes(), []string{"openid"}) {
		t.Fatal("public profile consent did not preserve the latest explicit openid-only approval")
	}
	withdrawn, err := fresh.ConsentDelete(f.ctx, oauth.ConsentDeleteRequest{Consent: ownConsentCommand(t, f, oauth.ConsentRemove, consent.ID(), consent.Version())})
	if err != nil || !withdrawn.Deleted {
		t.Fatal("ordinary public profile client consent withdrawal failed", err)
	}
	for _, live := range []string{token.AccessToken, access, narrowedToken.AccessToken} {
		if info, err := freshChild.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: live}); !errors.Is(err, oauth.ErrAccessDenied) || info != (op.UserInfo{}) {
			t.Fatal("withdrawn public consent left bearer-only profile UserInfo available", err)
		}
	}
	if !time.Now().Before(token.Expiry) || !time.Now().Before(narrowedToken.Expiry) {
		t.Fatal("public profile access expired before consent-withdrawal denial could be established")
	}
}

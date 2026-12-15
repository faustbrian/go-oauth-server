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

func TestNativeManagedPublicEmailBearerUserInfoMatchesIndependentTokenSubjectAndConsent(t *testing.T) {
	f := passwordFixture(t)
	signer, subjectKey := managedOIDCFixture(t, &f, false)
	installManagedPublicUserInfoBearer(t, f)
	var err error
	f.oauth.Protocol.OIDCScopes, err = oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
	if err != nil {
		t.Fatal(err)
	}
	f.oauth.Protocol.ManagedClients.PublicOIDC = true
	f.oauth.Protocol.ManagedClients.PublicOIDCScopes = []string{"openid", "email"}
	for _, tc := range []struct {
		name   string
		change func(*oauthpostgres.Config)
	}{
		{name: "unset public email ceiling", change: func(c *oauthpostgres.Config) { c.Protocol.ManagedClients.PublicOIDCScopes = nil }},
		{name: "wider public email ceiling", change: func(c *oauthpostgres.Config) {
			c.Protocol.ManagedClients.PublicOIDCScopes = []string{"email", "openid", "profile"}
		}},
		{name: "openid only catalog", change: func(c *oauthpostgres.Config) {
			c.Protocol.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid"})
		}},
		{name: "wider catalog", change: func(c *oauthpostgres.Config) {
			c.Protocol.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"email", "openid", "profile"})
		}},
		{name: "native public clients disabled", change: func(c *oauthpostgres.Config) { c.PublicClients = false }},
		{name: "managed public OIDC disabled", change: func(c *oauthpostgres.Config) { c.Protocol.ManagedClients.PublicOIDC = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := f.oauth
			managed := *candidate.Protocol.ManagedClients
			candidate.Protocol.ManagedClients = &managed
			tc.change(&candidate)
			if store, err := oauthpostgres.NewPublicEmailBearerUserInfoStore(f.pool, candidate, f.keys); !errors.Is(err, oauth.ErrInvalidRequest) || store != nil {
				t.Fatal("public email bearer constructor accepted an unselected configuration", err)
			}
		})
	}
	if store, err := oauthpostgres.NewPublicBearerUserInfoStore(f.pool, f.oauth, f.keys); !errors.Is(err, oauth.ErrInvalidRequest) || store != nil {
		t.Fatal("the existing public openid-only constructor acquired email behavior", err)
	}
	compose := func() (*oauth.Service, *op.Service) {
		t.Helper()
		store, err := oauthpostgres.NewPublicEmailBearerUserInfoStore(f.pool, f.oauth, f.keys)
		if err != nil {
			t.Fatal("native managed public email bearer composition failed", err)
		}
		core, err := oauth.NewService(f.oauth.Protocol, oauth.Dependencies{Sessions: f.sessions, Store: store, Clients: store})
		if err != nil {
			t.Fatal(err)
		}
		issuer := f.oauth.Protocol.Issuer.String()
		child, err := op.NewService(op.Config{Issuer: f.oauth.Protocol.Issuer, JWKSURI: issuer + "/oauth2/jwks", UserInfoEndpoint: issuer + "/oauth2/userinfo", Signing: signer, SubjectKey: subjectKey, Clock: clock.System{}, MaximumDuration: 4 * time.Second, EmailUserInfo: true}, core)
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
	request := clientCreateRequest(t, f, "managed-public-email-bearer")
	request.Public, request.Scopes = true, []string{"openid", "email"}
	created, err := service.ClientCreate(f.ctx, request)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || !created.Client.Public || created.Client.AuthenticationMethod != "none" || created.Client.SubjectRegistration != nil || !slices.Equal(created.Client.Scopes, []string{"email", "openid"}) {
		t.Fatal("genuine manager did not commit the default-subject public email registration", err)
	}
	if _, err := created.Secret.Reveal(); err == nil {
		t.Fatal("public email registration disclosed a client secret")
	}
	consumer := newManagedClaimsRP(t, f, service, child, created.Client)
	token, verified := consumer.issue(t, request.Scopes, "public-email-bearer-consented")
	if token.AccessToken == "" || token.RefreshToken == "" || !time.Now().Before(token.Expiry) {
		t.Fatal("secretless public email S256 exchange omitted current access or refresh custody")
	}
	var claims map[string]json.RawMessage
	if err := verified.Claims(&claims); err != nil || claims["email"] != nil || claims["email_verified"] != nil {
		t.Fatal("public email consent expanded the independently verified ID token", err)
	}
	source, err := service.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token.AccessToken})
	if err != nil || source.ClientID != created.Client.ID || source.ExpectedSubject != verified.Subject || !slices.Equal(source.Scopes, []string{"email", "openid"}) {
		t.Fatal("public email bearer did not locate its exact registered owner and consented grant", err)
	}
	email := managedClaimsEmail(t, f, source.UserID)
	assertEmail := func(current *oauth.Service, oidc *op.Service, access string) {
		t.Helper()
		source, err := current.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access})
		if err != nil || source.ClientID != created.Client.ID || source.ExpectedSubject != verified.Subject || !slices.Equal(source.Scopes, []string{"email", "openid"}) || !time.Now().Before(source.ExpiresAt) {
			t.Fatal("public email bearer lost its live owner, exact grant or independently verified subject", err)
		}
		info, err := oidc.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access})
		if err != nil || info.Subject != verified.Subject || info.Email != email || info.EmailVerified == nil || !*info.EmailVerified {
			t.Fatal("public bearer UserInfo lost the independent token subject or current verified native email", err)
		}
		serialized, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]json.RawMessage
		if err := json.Unmarshal(serialized, &claims); err != nil || len(claims) != 3 || claims["sub"] == nil || claims["email"] == nil || string(claims["email_verified"]) != "true" {
			t.Fatal("public email bearer UserInfo disclosed claims beyond sub and verified email", err)
		}
	}
	assertEmail(service, child, token.AccessToken)
	fresh, freshChild := compose()
	assertEmail(fresh, freshChild, token.AccessToken)
	rotated, err := fresh.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: created.Client.ID, RefreshToken: token.RefreshToken, Network: "192.0.2.1"})
	if err != nil || rotated.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("reconstructed public email bearer service could not refresh without a secret", err)
	}
	access, err := rotated.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	assertEmail(fresh, freshChild, access)
	narrowedToken, narrowed := consumer.issue(t, []string{"openid"}, "public-email-bearer-openid-only")
	if narrowed.Subject != verified.Subject {
		t.Fatal("narrower public email consent changed the same client's default subject")
	}
	if info, err := freshChild.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: narrowedToken.AccessToken}); err != nil || info != (op.UserInfo{Subject: verified.Subject}) {
		t.Fatal("openid-only public bearer grant disclosed email or lost its subject", err)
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
		t.Fatal("public email consent did not preserve the latest explicit openid-only approval")
	}
	withdrawn, err := fresh.ConsentDelete(f.ctx, oauth.ConsentDeleteRequest{Consent: ownConsentCommand(t, f, oauth.ConsentRemove, consent.ID(), consent.Version())})
	if err != nil || !withdrawn.Deleted {
		t.Fatal("ordinary public email client consent withdrawal failed", err)
	}
	for _, live := range []string{token.AccessToken, access, narrowedToken.AccessToken} {
		if info, err := freshChild.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: live}); !errors.Is(err, oauth.ErrAccessDenied) || info != (op.UserInfo{}) {
			t.Fatal("withdrawn public consent left bearer-only email UserInfo available", err)
		}
	}
	if !time.Now().Before(token.Expiry) || !time.Now().Before(narrowedToken.Expiry) {
		t.Fatal("public email access expired before consent-withdrawal denial could be established")
	}
}

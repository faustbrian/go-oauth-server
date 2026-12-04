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
	"golang.org/x/oauth2"
)

func TestNativeEmailBearerUserInfoMatchesIndependentTokenSubjectAndConsent(t *testing.T) {
	f := passwordFixture(t)
	signer, subjectKey := managedConfidentialOIDCFixture(t, &f, false)
	installUserInfoBearer(t, f)
	var err error
	f.oauth.Protocol.OIDCScopes, err = oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
	if err != nil {
		t.Fatal(err)
	}
	f.oauth.Protocol.ManagedClients.ConfidentialOIDC = true
	f.oauth.Protocol.ManagedClients.ConfidentialOIDCScopes = []string{"openid", "email"}
	store, err := oauthpostgres.NewEmailBearerUserInfoStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal("native confidential email bearer composition failed", err)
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
	request := clientCreateRequest(t, f, "managed-confidential-email-bearer")
	request.Scopes = []string{"openid", "email"}
	created, err := service.ClientCreate(f.ctx, request)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Client.Public || created.Client.AuthenticationMethod != "client_secret_basic" || created.Client.SubjectRegistration != nil || !slices.Equal(created.Client.Scopes, []string{"email", "openid"}) {
		t.Fatal("genuine manager did not commit confidential default-subject email registration", err)
	}
	secret, err := created.Secret.Reveal()
	if err != nil {
		t.Fatal("fresh confidential email registration omitted its initial secret")
	}
	consumer := newManagedClaimsRP(t, f, service, child, created.Client)
	consumer.client.ClientSecret, consumer.client.Endpoint.AuthStyle = secret, oauth2.AuthStyleInHeader
	token, verified := consumer.issue(t, request.Scopes, "email-bearer-consented")
	var claims map[string]json.RawMessage
	if err := verified.Claims(&claims); err != nil || claims["email"] != nil || claims["email_verified"] != nil {
		t.Fatal("email consent disclosed email claims in the independently verified ID token", err)
	}
	source, err := service.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token.AccessToken})
	if err != nil || source.ClientID != created.Client.ID || source.ExpectedSubject != verified.Subject || !slices.Equal(source.Scopes, []string{"email", "openid"}) {
		t.Fatal("bearer did not locate the exact registered owner and consented email grant", err)
	}
	email := managedClaimsEmail(t, f, source.UserID)
	info, err := child.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token.AccessToken})
	if err != nil || info.Subject != verified.Subject || info.Email != email || info.EmailVerified == nil || !*info.EmailVerified {
		t.Fatal("bearer-only UserInfo lost the independent token subject or current verified native email", err)
	}
	if info.Name != "" || info.PhoneNumber != "" || info.PhoneNumberVerified != nil {
		t.Fatal("email bearer UserInfo disclosed unselected account claims")
	}

	onlySubject, narrowed := consumer.issue(t, []string{"openid"}, "email-bearer-openid-only")
	if narrowed.Subject != verified.Subject {
		t.Fatal("openid-only approval changed the default subject for the same client")
	}
	if info, err := child.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: onlySubject.AccessToken}); err != nil || info != (op.UserInfo{Subject: verified.Subject}) {
		t.Fatal("openid-only bearer grant for the email-enabled client disclosed email or lost its subject", err)
	}
	list := ownConsentCommand(t, f, oauth.ConsentEnumerate, "", 0).Input()
	list.Limit = 10
	command, err := oauth.NewConsentCommand(list)
	if err != nil {
		t.Fatal(err)
	}
	consents, err := service.ConsentList(f.ctx, oauth.ConsentListRequest{Consent: command})
	if err != nil || len(consents.Page.Items()) != 1 || consents.NextCursor.String() != "" {
		t.Fatal("bounded own-consent list did not retain the registered email client", err)
	}
	consent := consents.Page.Items()[0]
	if consent.ClientID() != created.Client.ID || !slices.Equal(consent.Scopes(), []string{"openid"}) {
		t.Fatal("current consent did not preserve the latest explicit openid-only approval")
	}
	withdrawn, err := service.ConsentDelete(f.ctx, oauth.ConsentDeleteRequest{Consent: ownConsentCommand(t, f, oauth.ConsentRemove, consent.ID(), consent.Version())})
	if err != nil || !withdrawn.Deleted {
		t.Fatal("ordinary current consent withdrawal failed", err)
	}
	for _, live := range []*oauth2.Token{token, onlySubject} {
		if info, err := child.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: live.AccessToken}); !errors.Is(err, oauth.ErrAccessDenied) || info != (op.UserInfo{}) {
			t.Fatal("withdrawn consent left previously live bearer UserInfo available", err)
		}
		if !time.Now().Before(live.Expiry) {
			t.Fatal("access bearer expired before consent-withdrawal denial could be established")
		}
	}
}

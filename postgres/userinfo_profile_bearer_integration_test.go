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

func TestNativeProfileBearerUserInfoMatchesIndependentTokenSubjectAndCurrentProfile(t *testing.T) {
	f := profilePasswordFixture(t, false)
	signer, subjectKey := managedConfidentialOIDCFixture(t, &f, false)
	installUserInfoBearer(t, f)
	configureManagedConfidentialProfile(&f)
	f.oauth.Protocol.ManagedClients.ConfidentialOIDCScopes = []string{"openid", "profile"}
	store, err := oauthpostgres.NewProfileBearerUserInfoStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal("native confidential profile bearer composition failed", err)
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
	request := clientCreateRequest(t, f, "managed-confidential-profile-bearer")
	request.Scopes = []string{"openid", "profile"}
	created, err := service.ClientCreate(f.ctx, request)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Client.Public || created.Client.AuthenticationMethod != "client_secret_basic" || created.Client.SubjectRegistration != nil || !slices.Equal(created.Client.Scopes, request.Scopes) {
		t.Fatal("genuine manager did not commit confidential default-subject profile registration", err)
	}
	secret, err := created.Secret.Reveal()
	if err != nil {
		t.Fatal("fresh confidential profile registration omitted its initial secret")
	}
	consumer := newManagedClaimsRP(t, f, service, child, created.Client)
	consumer.client.ClientSecret, consumer.client.Endpoint.AuthStyle = secret, oauth2.AuthStyleInHeader
	token, verified := consumer.issue(t, request.Scopes, "profile-bearer-consented")
	var idClaims map[string]json.RawMessage
	if err := verified.Claims(&idClaims); err != nil || idClaims["name"] != nil {
		t.Fatal("profile consent disclosed the display name in the independently verified ID token", err)
	}
	source, err := service.UserInfoSourceByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: token.AccessToken})
	if err != nil || source.ClientID != created.Client.ID || source.ExpectedSubject != verified.Subject || !slices.Equal(source.Scopes, request.Scopes) {
		t.Fatal("bearer did not locate the exact registered owner and consented profile grant", err)
	}
	assertBearerProfile := func(access, name string) {
		t.Helper()
		info, err := child.UserInfoByBearer(f.ctx, oauth.UserInfoBearerRequest{AccessToken: access})
		if err != nil || info != (op.UserInfo{Subject: verified.Subject, Name: name}) {
			t.Fatal("bearer-only UserInfo lost the independent token subject or current selected display name", err)
		}
		wire, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]json.RawMessage
		if err := json.Unmarshal(wire, &claims); err != nil {
			t.Fatal(err)
		}
		var subject string
		if err := json.Unmarshal(claims["sub"], &subject); err != nil || subject != verified.Subject {
			t.Fatal("bearer UserInfo serialization lost the independently verified subject", err)
		}
		if name == "" {
			if len(claims) != 1 || claims["name"] != nil {
				t.Fatal("bearer UserInfo serialized an absent or unconsented optional display name")
			}
			return
		}
		var currentName string
		if err := json.Unmarshal(claims["name"], &currentName); err != nil || currentName != name || len(claims) != 2 {
			t.Fatal("bearer UserInfo disclosed claims beyond the subject and current selected display name", err)
		}
	}
	assertBearerProfile(token.AccessToken, "")
	mutateNativeProfile(t, f, "Current bearer display name")
	assertBearerProfile(token.AccessToken, "Current bearer display name")
	mutateNativeProfile(t, f, "Updated bearer display name")
	assertBearerProfile(token.AccessToken, "Updated bearer display name")

	onlySubject, narrowed := consumer.issue(t, []string{"openid"}, "profile-bearer-openid-only")
	if narrowed.Subject != verified.Subject {
		t.Fatal("openid-only approval changed the default subject for the same client")
	}
	assertBearerProfile(onlySubject.AccessToken, "")
	list := ownConsentCommand(t, f, oauth.ConsentEnumerate, "", 0).Input()
	list.Limit = 10
	command, err := oauth.NewConsentCommand(list)
	if err != nil {
		t.Fatal(err)
	}
	consents, err := service.ConsentList(f.ctx, oauth.ConsentListRequest{Consent: command})
	if err != nil || len(consents.Page.Items()) != 1 || consents.NextCursor.String() != "" {
		t.Fatal("bounded own-consent list did not retain the registered profile client", err)
	}
	consent := consents.Page.Items()[0]
	if consent.ClientID() != created.Client.ID || !slices.Equal(consent.Scopes(), []string{"openid"}) {
		t.Fatal("current consent did not preserve the latest explicit openid-only approval")
	}
	withdrawn, err := service.ConsentDelete(f.ctx, oauth.ConsentDeleteRequest{Consent: ownConsentCommand(t, f, oauth.ConsentRemove, consent.ID(), consent.Version())})
	if err != nil || !withdrawn.Deleted {
		t.Fatal("ordinary current profile consent withdrawal failed", err)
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

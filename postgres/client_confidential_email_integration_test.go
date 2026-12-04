//go:build integration && oauthflow

package oauthpostgres_test

import (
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

func managedConfidentialEmailServices(t *testing.T, f authenticatedPasswordFixture, signer *oauth.SigningService, subjectKey [32]byte) (*oauth.Service, *op.Service, *oauthpostgres.Store) {
	t.Helper()
	store, err := oauthpostgres.NewStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal("native confidential email composition failed", err)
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
	return service, child, store
}

func TestNativeManagedConfidentialEmailIndependentConsumer(t *testing.T) {
	f := passwordFixture(t)
	signer, subjectKey := managedConfidentialOIDCFixture(t, &f, false)
	f.oauth.Protocol.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
	f.oauth.Protocol.ManagedClients.ConfidentialOIDC = true
	before, _, _ := managedConfidentialEmailServices(t, f, signer, subjectKey)
	legacyRequest := clientCreateRequest(t, f, "before-confidential-email")
	legacyRequest.Scopes = []string{"openid"}
	legacy, err := before.ClientCreate(f.ctx, legacyRequest)
	if err != nil {
		t.Fatal("existing confidential openid registration failed", err)
	}
	legacySecret, err := legacy.Secret.Reveal()
	if err != nil {
		t.Fatal("existing confidential registration omitted initial secret")
	}
	f.oauth.Protocol.ManagedClients.ConfidentialOIDCScopes = []string{"openid", "email"}
	service, _, _ := managedConfidentialEmailServices(t, f, signer, subjectKey)
	r := clientCreateRequest(t, f, "managed-confidential-email")
	r.Scopes = []string{"openid", "email"}
	created, err := service.ClientCreate(f.ctx, r)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Client.Public || created.Client.AuthenticationMethod != "client_secret_basic" || created.Client.SubjectRegistration != nil || !slices.Equal(created.Client.Scopes, []string{"email", "openid"}) {
		t.Fatal("genuine manager did not commit confidential default-subject email", err)
	}
	secret, err := created.Secret.Reveal()
	if err != nil {
		t.Fatal("fresh confidential email commitment omitted initial secret")
	}
	if _, err := created.Secret.Reveal(); err == nil {
		t.Fatal("confidential email creation revealed its secret twice")
	}
	rebuilt, child, _ := managedConfidentialEmailServices(t, f, signer, subjectKey)
	read := oauth.ClientReadRequest{Owner: r.Owner, TenantID: f.tenant, Session: f.browser, ClientID: created.Client.ID}
	current, err := rebuilt.ClientGet(f.ctx, read)
	if err != nil || current.Client.ID != created.Client.ID || current.Client.Public || current.Client.AuthenticationMethod != "client_secret_basic" || current.Client.SubjectRegistration != nil || !slices.Equal(current.Client.Scopes, created.Client.Scopes) {
		t.Fatal("safe current get lost confidential email metadata", err)
	}
	read.ClientID, read.Limit = "", 10
	listed, err := rebuilt.ClientList(f.ctx, read)
	if err != nil || len(listed.Page.Items()) != 2 || !slices.ContainsFunc(listed.Page.Items(), func(c oauth.Client) bool {
		return c.ID == current.Client.ID && !c.Public && c.AuthenticationMethod == "client_secret_basic" && c.SubjectRegistration == nil && slices.Equal(c.Scopes, created.Client.Scopes)
	}) {
		t.Fatal("safe list lost populated confidential email registration", err)
	}
	for _, original := range []struct {
		request oauth.ClientManagementRequest
		result  oauth.ClientManagementResult
	}{{legacyRequest, legacy}, {r, created}} {
		retry, err := rebuilt.ClientCreate(f.ctx, original.request)
		if err != nil || !retry.Completion.Replayed || retry.Completion.CommandID != original.result.Completion.CommandID || retry.Client.ID != original.result.Client.ID || !slices.Equal(retry.Client.Scopes, original.result.Client.Scopes) || retry.Secret != (oauth.Token{}) {
			t.Fatal("confidential email activation changed original retry or redisclosed secret", err)
		}
	}
	consumer := newManagedClaimsRP(t, f, rebuilt, child, current.Client)
	consumer.client.ClientSecret, consumer.client.Endpoint.AuthStyle = secret, oauth2.AuthStyleInHeader
	token, verified := consumer.issue(t, r.Scopes, "confidential-email-original")
	source, err := rebuilt.UserInfoSource(f.ctx, oauth.UserInfoRequest{ClientID: current.Client.ID, AccessToken: token.AccessToken})
	if err != nil {
		t.Fatal("confidential email native subject authority unavailable", err)
	}
	email := managedClaimsEmail(t, f, source.UserID)
	consumer.userInfo(t, token, verified.Subject, r.Scopes, "", email, "")
	onlySubject, narrowed := consumer.issue(t, []string{"openid"}, "confidential-email-sub-only")
	if narrowed.Subject != verified.Subject {
		t.Fatal("openid-only confidential email consent changed the RP subject")
	}
	consumer.userInfo(t, onlySubject, verified.Subject, []string{"openid"}, "", email, "")
	legacyConsumer := newManagedClaimsRP(t, f, rebuilt, child, legacy.Client)
	legacyConsumer.client.ClientSecret, legacyConsumer.client.Endpoint.AuthStyle = legacySecret, oauth2.AuthStyleInHeader
	legacyToken, legacyID := legacyConsumer.issue(t, []string{"openid"}, "confidential-email-retained-openid")
	if legacyID.Subject != verified.Subject {
		t.Fatal("email selection changed the retained default subject")
	}
	legacyConsumer.userInfo(t, legacyToken, legacyID.Subject, []string{"openid"}, "", email, "")
	refreshed, err := rebuilt.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: current.Client.ID, ClientAuthentication: confidentialBasic(t, current.Client.ID, secret), RefreshToken: token.RefreshToken, Network: "192.0.2.1"})
	if err != nil || !slices.Equal(refreshed.Scopes, created.Client.Scopes) {
		t.Fatal("reconstructed confidential email refresh lost original scopes", err)
	}
	access, err := refreshed.AccessToken.Reveal()
	if err != nil {
		t.Fatal("fresh confidential email refresh omitted access")
	}
	consumer.userInfo(t, &oauth2.Token{AccessToken: access, TokenType: "Bearer"}, verified.Subject, r.Scopes, "", email, "")
	list := ownConsentCommand(t, f, oauth.ConsentEnumerate, "", 0).Input()
	list.Limit = 10
	command, err := oauth.NewConsentCommand(list)
	if err != nil {
		t.Fatal(err)
	}
	consents, err := rebuilt.ConsentList(f.ctx, oauth.ConsentListRequest{Consent: command})
	if err != nil || len(consents.Page.Items()) != 2 || consents.NextCursor.String() != "" {
		t.Fatal("bounded own-consent catalog omitted a populated confidential client", err)
	}
	var selected oauth.Consent
	for _, consent := range consents.Page.Items() {
		if consent.ClientID() == current.Client.ID {
			selected = consent
		}
	}
	if selected.ID() == "" || !slices.Equal(selected.Scopes(), []string{"openid"}) {
		t.Fatal("current confidential email consent lost the latest openid-only approval")
	}
	if _, err := rebuilt.ConsentDelete(f.ctx, oauth.ConsentDeleteRequest{Consent: ownConsentCommand(t, f, oauth.ConsentRemove, selected.ID(), selected.Version())}); err != nil {
		t.Fatal("actual confidential email consent withdrawal failed", err)
	}
	if out, err := child.UserInfo(f.ctx, oauth.UserInfoRequest{ClientID: current.Client.ID, AccessToken: access}); err == nil || out != (op.UserInfo{}) {
		t.Fatal("withdrawn confidential consent returned email claims")
	}
	legacyConsumer.userInfo(t, legacyToken, legacyID.Subject, []string{"openid"}, "", email, "")
}

func TestNativeManagedConfidentialEmailUnknownOriginalRecovery(t *testing.T) {
	fault := &oauthCommitFault{}
	f := passwordFixture(t, fault)
	signer, subjectKey := managedConfidentialOIDCFixture(t, &f, false)
	f.oauth.Protocol.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
	f.oauth.Protocol.ManagedClients.ConfidentialOIDC = true
	f.oauth.Protocol.ManagedClients.ConfidentialOIDCScopes = []string{"openid", "email"}
	service, _, store := managedConfidentialEmailServices(t, f, signer, subjectKey)
	r := clientCreateRequest(t, f, "confidential-email-unknown")
	r.Scopes = []string{"openid", "email"}
	fault.armed.Store(true)
	out, err := service.ClientCreate(f.ctx, r)
	if err == nil || !fault.hit.Load() || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.Completion.CommandID == "" || out.Secret != (oauth.Token{}) {
		t.Fatal("confidential email lost original unknown-commit custody")
	}
	recovery := oauthpostgres.RecoveryRequest{OperationID: "identity.oauth-server.client-create", CommandID: out.Completion.CommandID, ClientID: oauth.ManagedClientPrefix + string(out.Completion.CommandID), TenantID: f.tenant, Session: f.browser}
	metadata, err := store.Recover(f.ctx, recovery)
	if err != nil || metadata.CommandID != recovery.CommandID || metadata.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("confidential email original reconciliation failed", err)
	}
	rebuilt, _, _ := managedConfidentialEmailServices(t, f, signer, subjectKey)
	retry, err := rebuilt.ClientCreate(f.ctx, r)
	if err != nil || !retry.Completion.Replayed || retry.Completion.CommandID != recovery.CommandID || retry.Client.ID != recovery.ClientID || retry.Client.Public || retry.Client.AuthenticationMethod != "client_secret_basic" || !slices.Equal(retry.Client.Scopes, []string{"email", "openid"}) || retry.Secret != (oauth.Token{}) {
		t.Fatal("confidential email recovery changed original metadata or redisclosed secret", err)
	}
	current, err := rebuilt.ClientGet(f.ctx, oauth.ClientReadRequest{Owner: r.Owner, TenantID: f.tenant, Session: f.browser, ClientID: retry.Client.ID})
	if err != nil || current.Client.ID != retry.Client.ID || !slices.Equal(current.Client.Scopes, retry.Client.Scopes) {
		t.Fatal("recovered confidential email was unavailable to safe get", err)
	}
}

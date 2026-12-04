//go:build integration && oauthflow

package oauthpostgres_test

import (
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	op "github.com/faustbrian/go-oauth-server/oidc"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	"golang.org/x/oauth2"
)

func configureManagedConfidentialProfile(f *authenticatedPasswordFixture) {
	f.oauth.Protocol.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "profile"})
	f.oauth.Protocol.ManagedClients.ConfidentialOIDC = true
	schema := nativeProfileSchema()
	f.oauth.ProfileUserInfo = &oauthpostgres.ProfileUserInfoConfig{AttributeSchemas: []identity.AttributeSchema{schema}, ProfileSchema: kernel.ProfileSchemaRef{ID: schema.ID, Version: schema.Version}}
}

func managedConfidentialProfileServices(t *testing.T, f authenticatedPasswordFixture, signer *oauth.SigningService, subjectKey [32]byte) (*oauth.Service, *op.Service, *oauthpostgres.Store) {
	t.Helper()
	store, err := oauthpostgres.NewStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal("native confidential profile composition failed", err)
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
	return service, child, store
}

func TestNativeManagedConfidentialProfileIndependentConsumer(t *testing.T) {
	f := profilePasswordFixture(t, false)
	signer, subjectKey := managedConfidentialOIDCFixture(t, &f, false)
	configureManagedConfidentialProfile(&f)
	before, _, _ := managedConfidentialProfileServices(t, f, signer, subjectKey)
	legacyRequest := clientCreateRequest(t, f, "before-confidential-profile")
	legacyRequest.Scopes = []string{"openid"}
	legacy, err := before.ClientCreate(f.ctx, legacyRequest)
	if err != nil {
		t.Fatal("existing confidential openid registration failed", err)
	}
	legacySecret, err := legacy.Secret.Reveal()
	if err != nil {
		t.Fatal("existing confidential registration omitted initial secret")
	}
	f.oauth.Protocol.ManagedClients.ConfidentialOIDCScopes = []string{"openid", "profile"}
	service, child, _ := managedConfidentialProfileServices(t, f, signer, subjectKey)
	r := clientCreateRequest(t, f, "managed-confidential-profile")
	r.Scopes = []string{"openid", "profile"}
	created, err := service.ClientCreate(f.ctx, r)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Client.Public || created.Client.AuthenticationMethod != "client_secret_basic" || created.Client.SubjectRegistration != nil || !slices.Equal(created.Client.Scopes, r.Scopes) {
		t.Fatal("genuine manager did not commit confidential default-subject profile", err)
	}
	secret, err := created.Secret.Reveal()
	if err != nil {
		t.Fatal("fresh confidential profile commitment omitted initial secret")
	}
	rebuilt, rebuiltChild, _ := managedConfidentialProfileServices(t, f, signer, subjectKey)
	read := oauth.ClientReadRequest{Owner: r.Owner, TenantID: f.tenant, Session: f.browser, ClientID: created.Client.ID}
	current, err := rebuilt.ClientGet(f.ctx, read)
	if err != nil || current.Client.ID != created.Client.ID || current.Client.Public || current.Client.AuthenticationMethod != "client_secret_basic" || current.Client.SubjectRegistration != nil || !slices.Equal(current.Client.Scopes, r.Scopes) {
		t.Fatal("safe current get lost confidential profile registration", err)
	}
	read.ClientID, read.Limit = "", 10
	listed, err := rebuilt.ClientList(f.ctx, read)
	if err != nil || len(listed.Page.Items()) != 2 {
		t.Fatal("safe list lost populated confidential profile catalog", err)
	}
	for _, request := range []oauth.ClientManagementRequest{legacyRequest, r} {
		retry, err := rebuilt.ClientCreate(f.ctx, request)
		if err != nil || !retry.Completion.Replayed || retry.Secret != (oauth.Token{}) {
			t.Fatal("confidential profile activation lost metadata-only original retry", err)
		}
	}
	consumer := newManagedClaimsRP(t, f, rebuilt, rebuiltChild, current.Client)
	consumer.client.ClientSecret, consumer.client.Endpoint.AuthStyle = secret, oauth2.AuthStyleInHeader
	token, verified := consumer.issue(t, r.Scopes, "confidential-profile-original")
	consumer.userInfo(t, token, verified.Subject, r.Scopes, "", "", "")
	profile := mutateNativeProfile(t, f, "Current confidential display name")
	consumer.userInfo(t, token, verified.Subject, r.Scopes, profile.Name, "", "")
	profile = mutateNativeProfile(t, f, "Updated confidential display name")
	consumer.userInfo(t, token, verified.Subject, r.Scopes, profile.Name, "", "")
	onlySubject, narrowed := consumer.issue(t, []string{"openid"}, "confidential-profile-sub-only")
	if narrowed.Subject != verified.Subject {
		t.Fatal("confidential consent narrowing changed the RP subject")
	}
	consumer.userInfo(t, onlySubject, verified.Subject, []string{"openid"}, profile.Name, "", "")
	legacyConsumer := newManagedClaimsRP(t, f, service, child, legacy.Client)
	legacyConsumer.client.ClientSecret, legacyConsumer.client.Endpoint.AuthStyle = legacySecret, oauth2.AuthStyleInHeader
	legacyToken, legacyID := legacyConsumer.issue(t, []string{"openid"}, "confidential-profile-retained-openid")
	legacyConsumer.userInfo(t, legacyToken, legacyID.Subject, []string{"openid"}, profile.Name, "", "")
	if legacyID.Subject != verified.Subject {
		t.Fatal("profile activation changed the existing default subject")
	}
	refreshed, err := rebuilt.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.RefreshTokenGrant, ClientID: current.Client.ID, ClientAuthentication: confidentialBasic(t, current.Client.ID, secret), RefreshToken: token.RefreshToken, Network: "192.0.2.1"})
	if err != nil {
		t.Fatal("confidential profile reconstruction lost original refresh", err)
	}
	access, err := refreshed.AccessToken.Reveal()
	if err != nil {
		t.Fatal("fresh confidential profile refresh omitted access")
	}
	consumer.userInfo(t, &oauth2.Token{AccessToken: access, TokenType: "Bearer"}, verified.Subject, r.Scopes, profile.Name, "", "")
	f.oauth.Protocol.Clock = emailClock(func() time.Time { return refreshed.ExpiresAt.Add(time.Second) })
	_, expiredChild, _ := managedConfidentialProfileServices(t, f, signer, subjectKey)
	if out, err := expiredChild.UserInfo(f.ctx, oauth.UserInfoRequest{ClientID: current.Client.ID, AccessToken: access}); err == nil || out != (op.UserInfo{}) {
		t.Fatal("expired original confidential profile authority returned claims")
	}
	f.oauth.Protocol.Clock = clock.System{}
	list := ownConsentCommand(t, f, oauth.ConsentEnumerate, "", 0).Input()
	list.Limit = 10
	listCommand, err := oauth.NewConsentCommand(list)
	if err != nil {
		t.Fatal(err)
	}
	consents, err := rebuilt.ConsentList(f.ctx, oauth.ConsentListRequest{Consent: listCommand})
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
		t.Fatal("current confidential consent did not retain the latest openid-only approval")
	}
	if _, err := rebuilt.ConsentDelete(f.ctx, oauth.ConsentDeleteRequest{Consent: ownConsentCommand(t, f, oauth.ConsentRemove, selected.ID(), selected.Version())}); err != nil {
		t.Fatal("confidential profile consent withdrawal failed", err)
	}
	if out, err := rebuiltChild.UserInfo(f.ctx, oauth.UserInfoRequest{ClientID: current.Client.ID, AccessToken: access}); err == nil || out != (op.UserInfo{}) {
		t.Fatal("withdrawn confidential profile consent returned claims")
	}
	legacyConsumer.userInfo(t, legacyToken, legacyID.Subject, []string{"openid"}, profile.Name, "", "")
}

func TestNativeManagedConfidentialProfileUnknownOriginalRecovery(t *testing.T) {
	fault := &oauthCommitFault{}
	schema := nativeProfileSchema()
	f := passwordFixtureWithProfileSchema(t, false, &schema, fault)
	signer, subjectKey := managedConfidentialOIDCFixture(t, &f, false)
	configureManagedConfidentialProfile(&f)
	f.oauth.Protocol.ManagedClients.ConfidentialOIDCScopes = []string{"openid", "profile"}
	service, _, store := managedConfidentialProfileServices(t, f, signer, subjectKey)
	r := clientCreateRequest(t, f, "confidential-profile-unknown")
	r.Scopes = []string{"openid", "profile"}
	fault.armed.Store(true)
	out, err := service.ClientCreate(f.ctx, r)
	if err == nil || !fault.hit.Load() || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.Completion.CommandID == "" || out.Secret != (oauth.Token{}) {
		t.Fatal("confidential profile lost original unknown-commit custody")
	}
	recovery := oauthpostgres.RecoveryRequest{OperationID: "identity.oauth-server.client-create", CommandID: out.Completion.CommandID, ClientID: oauth.ManagedClientPrefix + string(out.Completion.CommandID), TenantID: f.tenant, Session: f.browser}
	metadata, err := store.Recover(f.ctx, recovery)
	if err != nil || metadata.CommandID != recovery.CommandID || metadata.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("confidential profile original reconciliation failed", err)
	}
	rebuilt, _, _ := managedConfidentialProfileServices(t, f, signer, subjectKey)
	retry, err := rebuilt.ClientCreate(f.ctx, r)
	if err != nil || !retry.Completion.Replayed || retry.Completion.CommandID != recovery.CommandID || retry.Client.ID != recovery.ClientID || retry.Client.Public || retry.Client.AuthenticationMethod != "client_secret_basic" || !slices.Equal(retry.Client.Scopes, r.Scopes) || retry.Secret != (oauth.Token{}) {
		t.Fatal("confidential profile recovery changed original metadata or redisclosed secret", err)
	}
	read, err := rebuilt.ClientGet(f.ctx, oauth.ClientReadRequest{Owner: r.Owner, TenantID: f.tenant, Session: f.browser, ClientID: retry.Client.ID})
	if err != nil || read.Client.ID != retry.Client.ID || !slices.Equal(read.Client.Scopes, r.Scopes) {
		t.Fatal("recovered confidential profile was unavailable to safe get", err)
	}
}

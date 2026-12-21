//go:build integration && oauthflow

package oauthpostgres_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	"golang.org/x/oauth2"
)

type authorizationPreloginSnapshot struct {
	state, version              string
	record, command             []byte
	grants, effects, lifecycles int
}

func readAuthorizationPreloginSnapshot(t *testing.T, f authenticatedPasswordFixture, flow identity.PreAuthTransactionID, client string) authorizationPreloginSnapshot {
	t.Helper()
	var out authorizationPreloginSnapshot
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,version::text,record,command_id,
 (SELECT count(*) FROM oauth_store.grants WHERE client_id=$3),
 (SELECT count(*) FROM oauth_store.effects e JOIN oauth_store.grants g ON g.grant_id=e.grant_id WHERE g.client_id=$3 AND e.operation_id='identity.oauth-server.authorize'),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='grant.created.v1')
 FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(f.tenant), string(flow), client).Scan(&out.state, &out.version, &out.record, &out.command, &out.grants, &out.effects, &out.lifecycles)
	if err != nil {
		t.Fatal("original preauth/OAuth state unavailable", err)
	}
	return out
}

func TestNativeAuthorizationPreloginOriginalSignedContextPasswordConsentAndCode(t *testing.T) {
	var provisional atomic.Bool
	fault := &oauthCommitFault{beforeWrite: func(wire []byte) {
		if bytes.Contains(wire, []byte(`INSERT INTO "oauth_store".grants(`)) {
			provisional.Store(true)
		}
	}}
	f := passwordFixture(t, fault)
	f.oauth.Protocol.AccessTTL, f.oauth.Protocol.ContinuationTTL = 5*time.Minute, 5*time.Minute
	signing, _ := managedOIDCFixture(t, &f, false)
	var material [32]byte
	if _, err := rand.Read(material[:]); err != nil {
		t.Fatal("selected flow key unavailable")
	}
	flowKey, err := session.NewDigestKey(31, material[:])
	clear(material[:])
	if err != nil {
		t.Fatal(err)
	}
	selection := oauthpostgres.AuthorizationPreloginConfig{ActorID: baselineActor, LookupKeys: []session.DigestKey{flowKey}, ActiveLookupKeyVersion: 31}
	store, err := oauthpostgres.NewAuthorizationPreloginStore(f.pool, f.oauth, f.keys, selection)
	if err != nil {
		t.Fatal("selected original native composition unavailable", err)
	}
	core, err := oauth.NewService(f.oauth.Protocol, oauth.Dependencies{Sessions: f.sessions, Store: store, Clients: store})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := oauth.NewAuthorizationPreloginService(core, signing)
	if err != nil {
		t.Fatal(err)
	}
	r := clientCreateRequest(t, f, "authorize-prelogin-public-client")
	r.Public = true
	created, err := core.ClientCreate(f.ctx, r)
	if err != nil {
		t.Fatal("current manager could not create browser registration", err)
	}
	f.signOut()
	verifier := oauth2.GenerateVerifier()
	request := oauth.AuthorizationRequest{ClientID: created.Client.ID, RedirectURI: created.Client.Redirects[0], Scopes: []string{"identity:read"}, Resource: f.oauth.Protocol.Resource, State: "original-prelogin-state", CodeChallenge: oauth2.S256ChallengeFromVerifier(verifier)}
	issued, err := selected.Begin(f.ctx, oauth.AuthorizationPreloginRequest{TenantID: f.tenant, Request: request, Network: "192.0.2.1"})
	if err != nil || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("anonymous original flow did not commit", err)
	}
	wire, err := issued.Context.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := signing.VerifyAuthorizationContext(f.ctx, wire)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := proof.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	before := readAuthorizationPreloginSnapshot(t, f, bound.FlowID, created.Client.ID)
	if before.state != "issued" || before.version != "1" || before.grants != 0 || before.effects != 0 {
		t.Fatal("prelogin creation granted OAuth authority before login")
	}
	display := oauth.ClientGetPublicPreloginRequest{TenantID: f.tenant, ClientID: created.Client.ID, Context: wire, Cookie: issued.Issuance.Token}
	if out, err := selected.ClientGetPublicPrelogin(f.ctx, display); err != nil || out.ClientID != created.Client.ID {
		t.Fatal("actual original signed context/cookie did not admit minimal display", err)
	}
	wrong := display
	wrong.Cookie, _ = session.ParseToken(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	if out, err := selected.ClientGetPublicPrelogin(f.ctx, wrong); err == nil || out.ClientID != "" {
		t.Fatal("display accepted foreign cookie")
	}
	if out, err := core.Authorize(f.ctx, oauth.AuthorizeRequest{TenantID: f.tenant, Request: request, Network: "192.0.2.1"}); err != nil || out.Outcome != oauth.LoginRequired {
		t.Fatal("legacy anonymous authorize changed", err)
	}
	browser, csrf := f.signInAgain()
	resume := oauth.AuthorizationPreloginContinueRequest{TenantID: f.tenant, ClientID: created.Client.ID, Context: wire, Cookie: issued.Issuance.Token, Session: browser, Origin: f.oauth.Protocol.Issuer.String(), CSRF: csrf, Network: "192.0.2.1"}
	for _, variant := range []string{"anonymous", "revoked-session", "wrong-origin", "wrong-CSRF", "wrong-cookie"} {
		bad := resume
		switch variant {
		case "anonymous":
			bad.Session = auth.BearerCredential{}
		case "revoked-session":
			bad.Session = f.browser
		case "wrong-origin":
			bad.Origin = "https://other.example"
		case "wrong-CSRF":
			bad.CSRF, _ = session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
		case "wrong-cookie":
			bad.Cookie = wrong.Cookie
		}
		out, err := selected.Authorize(f.ctx, bad)
		if err == nil && out.Outcome != oauth.LoginRequired || out.Outcome == oauth.ConsentRequired {
			t.Fatal("unbound browser resumed original authorization", variant)
		}
		if _, reveal := out.Continuation.Reveal(); reveal == nil {
			t.Fatal("denied original flow returned an interaction", variant)
		}
	}
	denied := readAuthorizationPreloginSnapshot(t, f, bound.FlowID, created.Client.ID)
	if denied.state != "issued" || denied.version != "1" || denied.grants != 0 || denied.effects != 0 || !bytes.Equal(denied.record, before.record) {
		t.Fatal("denial consumed/renewed original flow or created OAuth authority")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE audit.records ADD CONSTRAINT refuse_prelogin_authorize CHECK(action<>'identity.oauth_server.authorize')`); err != nil {
		t.Fatal(err)
	}
	failed, err := selected.Authorize(f.ctx, resume)
	if err == nil || !provisional.Load() {
		t.Fatal("required audit denial did not follow actual provisional OAuth mutation", err)
	}
	if _, err := failed.Continuation.Reveal(); err == nil {
		t.Fatal("failed transaction disclosed interaction")
	}
	rolledBack := readAuthorizationPreloginSnapshot(t, f, bound.FlowID, created.Client.ID)
	if rolledBack.state != "issued" || rolledBack.version != "1" || rolledBack.grants != 0 || rolledBack.effects != 0 || rolledBack.lifecycles != 0 || !bytes.Equal(rolledBack.record, before.record) {
		t.Fatal("required effect failure separated preauth consumption from original OAuth transaction")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE audit.records DROP CONSTRAINT refuse_prelogin_authorize`); err != nil {
		t.Fatal(err)
	}
	interaction, err := selected.Authorize(f.ctx, resume)
	if err != nil || interaction.Outcome != oauth.ConsentRequired || interaction.ExpiresAt.After(bound.ExpiresAt) {
		t.Fatal("original signed login continuation did not create bounded consent interaction", err)
	}
	after := readAuthorizationPreloginSnapshot(t, f, bound.FlowID, created.Client.ID)
	command, _ := base64.RawURLEncoding.DecodeString(string(interaction.CommandID))
	if after.state != "consumed" || after.version != "3" || !bytes.Equal(after.command, command) || after.grants != 1 || after.effects != 1 || after.lifecycles != 1 || !bytes.Equal(after.record, before.record) {
		t.Fatalf("original authorize command and flow were not committed atomically: state=%s version=%s command_match=%t record_match=%t grants=%d effects=%d lifecycles=%d", after.state, after.version, bytes.Equal(after.command, command), bytes.Equal(after.record, before.record), after.grants, after.effects, after.lifecycles)
	}
	if out, err := selected.Authorize(f.ctx, resume); err == nil || out.Outcome == oauth.ConsentRequired {
		t.Fatal("consumed original flow replayed")
	}
	if out, err := selected.ClientGetPublicPrelogin(f.ctx, display); err == nil || out.ClientID != "" {
		t.Fatal("consumed original flow remained display eligible")
	}
	restarted, err := oauthpostgres.NewAuthorizationPreloginStore(f.pool, f.oauth, f.keys, selection)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := restarted.Recover(f.ctx, oauthpostgres.RecoveryRequest{OperationID: session.OAuthAuthorizationPreAuthAction, CommandID: interaction.CommandID, ClientID: created.Client.ID, TenantID: f.tenant, Session: browser})
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original coordinator could not recover committed selected interaction", err)
	}
	continuation, err := interaction.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	approved, err := core.Continue(f.ctx, oauth.ContinueRequest{TenantID: f.tenant, ClientID: created.Client.ID, Session: browser, CSRF: csrf, Origin: resume.Origin, Network: resume.Network, Continuation: continuation, Approve: true})
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect || approved.Request.State != request.State {
		t.Fatal("original consent/code path did not retain signed request", err)
	}
	code, err := approved.Code.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := core.Token(f.ctx, oauth.TokenRequest{GrantType: oauth.AuthorizationCodeGrant, ClientID: created.Client.ID, Code: code, RedirectURI: request.RedirectURI, CodeVerifier: verifier, Network: resume.Network})
	if err != nil {
		t.Fatal("original S256 code did not exchange after selected login/consent", err)
	}
	if token, err := tokens.AccessToken.Reveal(); err != nil || token == "" {
		t.Fatal("successful original exchange did not return access custody", err)
	}
}

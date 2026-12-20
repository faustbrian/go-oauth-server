//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	op "github.com/faustbrian/go-oauth-server/oidc"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"golang.org/x/oauth2"
)

func nativePairwiseSelectionFixture(t *testing.T, faults ...*oauthCommitFault) selectAccountFixture {
	t.Helper()
	return nativePairwiseSelectionFixtureProfile(t, false, faults...)
}

func nativePairwiseSelectionFixtureProfile(t *testing.T, immediateFreshness bool, faults ...*oauthCommitFault) selectAccountFixture {
	t.Helper()
	x := nativeSelectAccountFixture(t, faults...)
	installPairwiseMigration(t, x.f)
	registration, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := range x.f.oauth.Protocol.Clients {
		x.f.oauth.Protocol.Clients[i].SubjectRegistration = &registration
	}
	policy := pairwisePolicy(t, x.f, 1, [32]byte{1, 2, 3})
	store, err := oauthpg.NewPairwiseAccountSelectionStore(x.f.pool, x.f.oauth, x.f.keys, x.accounts)
	if immediateFreshness {
		store, err = oauthpg.NewPairwiseFreshAccountSelectionStore(x.f.pool, x.f.oauth, x.f.keys, x.accounts)
	}
	if err != nil {
		t.Fatal(err)
	}
	key, _ := policy.KeyRegistration(1)
	if err := store.InstallSubjectKey(x.f.ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateSubjectKey(x.f.ctx, "subjects", 1, 1); err != nil {
		t.Fatal(err)
	}
	core, err := oauth.NewService(x.f.oauth.Protocol, oauth.Dependencies{Sessions: x.f.sessions, Store: store, Clients: store})
	if err != nil {
		t.Fatal(err)
	}
	issuer := x.f.oauth.Protocol.Issuer.String()
	child, err := op.NewService(op.Config{Issuer: x.f.oauth.Protocol.Issuer, JWKSURI: issuer + "/oauth2/jwks", UserInfoEndpoint: issuer + "/oauth2/userinfo", Signing: x.signing, SubjectKey: [32]byte{42}, SubjectPolicy: policy, Clock: clock.System{}, MaximumDuration: 4 * time.Second}, core)
	if err != nil {
		t.Fatal(err)
	}
	x.service, err = core.WithOIDC(child)
	if err != nil {
		t.Fatal(err)
	}
	x.child, x.store = child, store
	return x
}

func requirePairwiseSelectionBindings(t *testing.T, x selectAccountFixture, pending oauth.AuthorizeResult, wantGrantBindings, wantMappings int) {
	t.Helper()
	var grants, mappings int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT (SELECT count(*) FROM oauth_store.grant_subject_bindings WHERE grant_id=$1),(SELECT count(*) FROM oauth_store.subject_bindings)`, string(pending.CommandID)).Scan(&grants, &mappings); err != nil {
		t.Fatal(err)
	}
	if grants != wantGrantBindings || mappings != wantMappings {
		t.Fatalf("pairwise mapping custody mismatch: grant associations=%d mappings=%d", grants, mappings)
	}
}

func TestNativePairwiseSelectAccountBindsActualBOnlyOnce(t *testing.T) {
	x := nativePairwiseSelectionFixture(t)
	verifier := oauth2.GenerateVerifier()
	request := consentPromptRequest(x.f, verifier)
	request.Request.Prompt = "select_account"
	request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
	pending, err := x.service.Authorize(x.f.ctx, request)
	if err != nil || pending.Outcome != oauth.AccountSelectionRequired {
		t.Fatal("registered pairwise selection did not reach original native continuation", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	wire, err := pending.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	complete := oauth.ContinueRequest{TenantID: x.f.tenant, Session: x.f.browser, CSRF: x.f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: x.f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: true,
		AccountSelection: &oauth.AccountSelectionRequest{Browser: *request.AccountSelection, TargetSessionID: x.selectedID, TargetSession: x.selected, TargetCSRF: x.b.CSRF}}
	denied := complete
	choice := *complete.AccountSelection
	choice.TargetCSRF = x.a.CSRF
	denied.AccountSelection = &choice
	if out, err := x.service.Continue(x.f.ctx, denied); !errors.Is(err, oauth.ErrAccessDenied) || out.Code != (oauth.Token{}) {
		t.Fatal("wrong selected member synchronizer disclosed a result", err)
	}
	x.requireUnadopted(t, pending)
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
	approved, err := x.service.Continue(x.f.ctx, complete)
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect {
		t.Fatal("actual native B did not receive original pairwise grant", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 1, 1)
	got, err := x.f.sessions.Get(x.f.ctx, x.b.Session)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := got.Session.Bindings()
	var user, subject string
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT user_id,subject FROM oauth_store.subject_bindings`).Scan(&user, &subject); err != nil || user != string(b.UserID) {
		t.Fatal("pairwise selection bound the original actor instead of actual B", err)
	}
	verifyOriginalAuthenticationOutcome(t, x.f, x.service, x.child, request.Request, approved, verifier, authenticationAt(t, x.f, x.selected), subject)
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("pairwise selection replay disclosed a new code", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 1, 1)
}

func TestNativePairwiseSelectAccountChangedKeyDeniesWithoutBinding(t *testing.T) {
	x := nativePairwiseSelectionFixture(t)
	_, pending, complete := x.begin(t)
	newPolicy := pairwisePolicy(t, x.f, 2, [32]byte{4, 5, 6})
	key, _ := newPolicy.KeyRegistration(2)
	if err := x.store.InstallSubjectKey(x.f.ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := x.store.ActivateSubjectKey(x.f.ctx, "subjects", 1, 2); err != nil {
		t.Fatal(err)
	}
	if out, err := x.service.Continue(x.f.ctx, complete); !errors.Is(err, oauth.ErrAccessDenied) || out.Code != (oauth.Token{}) {
		t.Fatal("stale subject policy bound or disclosed selected authority", err)
	}
	x.requireUnadopted(t, pending)
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
}

func TestNativePairwiseSelectAccountExplicitDeclineDoesNotBind(t *testing.T) {
	x := nativePairwiseSelectionFixture(t)
	_, pending, complete := x.begin(t)
	complete.Approve, complete.AccountSelection = false, nil
	declined, err := x.service.Continue(x.f.ctx, complete)
	if err != nil || declined.Outcome != oauth.AuthorizationDenied || declined.Code != (oauth.Token{}) {
		t.Fatal("explicit pairwise decline did not terminate without subject binding", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
}

func TestNativePairwiseSelectAccountLostCommitRecoversMetadataOnly(t *testing.T) {
	fault := &oauthCommitFault{}
	x := nativePairwiseSelectionFixture(t, fault)
	_, pending, complete := x.begin(t)
	fault.armed.Store(true)
	lost, err := x.service.Continue(x.f.ctx, complete)
	if !fault.hit.Load() || err == nil || lost.Outcome != oauth.AuthorizationUnknown || lost.CommandID == "" || lost.Code != (oauth.Token{}) || lost.Continuation != (oauth.Token{}) {
		t.Fatal("lost pairwise selection COMMIT exposed material", err)
	}
	metadata, err := x.store.Recover(x.f.ctx, oauthpg.RecoveryRequest{OperationID: "identity.oauth-server.continue", CommandID: lost.CommandID, ClientID: complete.ClientID, TenantID: x.f.tenant, Session: x.f.browser, Token: complete.Continuation, AccountSelectionSession: x.selected})
	if err != nil || metadata.Outcome != identity.CommitOutcomeCommitted || metadata.CommandID != lost.CommandID {
		t.Fatal("pairwise selection did not recover exact committed metadata only", err)
	}
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("pairwise unknown-commit retry disclosed a replacement code", err)
	}
	requirePairwiseSelectionBindings(t, x, pending, 1, 1)
}

func TestNativePairwiseSelectAccountLostDeclineRecoversOriginalActorOnly(t *testing.T) {
	fault := &oauthCommitFault{}
	x := nativePairwiseSelectionFixture(t, fault)
	_, pending, complete := x.begin(t)
	complete.Approve, complete.AccountSelection = false, nil
	fault.armed.Store(true)
	lost, err := x.service.Continue(x.f.ctx, complete)
	if !fault.hit.Load() || err == nil || lost.Outcome != oauth.AuthorizationUnknown || lost.CommandID == "" || lost.Code != (oauth.Token{}) {
		t.Fatal("lost pairwise decline claimed a definite result", err)
	}
	request := oauthpg.RecoveryRequest{OperationID: "identity.oauth-server.continue", CommandID: lost.CommandID, ClientID: complete.ClientID, TenantID: x.f.tenant, Session: x.f.browser, Token: complete.Continuation}
	metadata, err := x.store.Recover(x.f.ctx, request)
	if err != nil || metadata.Outcome != identity.CommitOutcomeCommitted || metadata.CommandID != lost.CommandID {
		t.Fatal("original actor did not recover exact declined metadata", err)
	}
	request.Session = x.selected
	if _, err := x.store.Recover(x.f.ctx, request); err == nil {
		t.Fatal("unchosen member recovered original actor's declined flow")
	}
	requirePairwiseSelectionBindings(t, x, pending, 0, 0)
}

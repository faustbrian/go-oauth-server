//go:build integration && oauthflow

package oauthpostgres_test

import (
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"golang.org/x/oauth2"
)

func TestNativeSelectAccountMaxAgeZeroRequiresSelectedReauthentication(t *testing.T) {
	x := nativeSelectAccountFixtureProfile(t, true)
	verifier := oauth2.GenerateVerifier()
	request := consentPromptRequest(x.f, verifier)
	request.Request.Prompt, request.Request.MaxAge = "select_account", new(uint32(0))
	request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
	pending, err := x.service.Authorize(x.f.ctx, request)
	if err != nil || pending.Outcome != oauth.AccountSelectionRequired || pending.Code != (oauth.Token{}) || pending.Request.MaxAge == nil || *pending.Request.MaxAge != 0 {
		t.Fatal("explicit zero age did not preserve original native account-choice continuation", err)
	}
	wire, err := pending.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	complete := oauth.ContinueRequest{TenantID: x.f.tenant, Session: x.f.browser, CSRF: x.f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: x.f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: true,
		AccountSelection: &oauth.AccountSelectionRequest{Browser: *request.AccountSelection, TargetSessionID: x.selectedID, TargetSession: x.selected, TargetCSRF: x.b.CSRF}}
	if out, err := x.service.Continue(x.f.ctx, complete); !errors.Is(err, oauth.ErrLoginRequired) || out.Code != (oauth.Token{}) {
		t.Fatal("old enrolled B bypassed immediate genuine reauthentication", err)
	}
	x.requireUnadopted(t, pending)
	// An enrolled B1 cookie is not fresh authentication, even with its own
	// correct synchronizer. Neither is A's genuine same-human reauthentication.
	complete.AccountSelection.Reauthentication = &oauth.AccountSelectionReauthentication{Session: x.selected, CSRF: x.b.CSRF}
	if out, err := x.service.Continue(x.f.ctx, complete); !errors.Is(err, oauth.ErrLoginRequired) || out.Code != (oauth.Token{}) {
		t.Fatal("old enrolled B session substituted for new proof", err)
	}
	x.requireUnadopted(t, pending)
	wrong, wrongCSRF := x.f.signInAgain()
	complete.AccountSelection.Reauthentication = &oauth.AccountSelectionReauthentication{Session: wrong, CSRF: wrongCSRF}
	if out, err := x.service.Continue(x.f.ctx, complete); !errors.Is(err, oauth.ErrLoginRequired) || out.Code != (oauth.Token{}) {
		t.Fatal("genuine A reauthentication substituted for selected B", err)
	}
	x.requireUnadopted(t, pending)
	fresh, csrf := x.selectedSignInAgain()
	complete.AccountSelection.Reauthentication = &oauth.AccountSelectionReauthentication{Session: fresh, CSRF: x.b.CSRF}
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("B1 synchronizer substituted for B2's independent synchronizer", err)
	}
	x.requireUnadopted(t, pending)
	complete.AccountSelection.Reauthentication.CSRF = csrf
	approved, err := x.service.Continue(x.f.ctx, complete)
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect || approved.ExpiresAt.After(pending.ExpiresAt) {
		t.Fatal("genuine fresh B2 did not complete original selected grant", err)
	}
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("fresh selected continuation replay disclosed a second code", err)
	}
	verifyOriginalAuthenticationOutcome(t, x.f, x.service, x.child, request.Request, approved, verifier, authenticationAt(t, x.f, fresh), "")
}

func (x selectAccountFixture) beginFreshZero(t *testing.T) (oauth.AuthorizeResult, oauth.ContinueRequest) {
	t.Helper()
	request := consentPromptRequest(x.f, oauth2.GenerateVerifier())
	request.Request.Prompt, request.Request.MaxAge = "select_account", new(uint32(0))
	request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
	pending, err := x.service.Authorize(x.f.ctx, request)
	if err != nil || pending.Outcome != oauth.AccountSelectionRequired {
		t.Fatal("original selected zero-age interaction", err)
	}
	wire, err := pending.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	fresh, csrf := x.selectedSignInAgain()
	return pending, oauth.ContinueRequest{TenantID: x.f.tenant, Session: x.f.browser, CSRF: x.f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: x.f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: true,
		AccountSelection: &oauth.AccountSelectionRequest{Browser: *request.AccountSelection, TargetSessionID: x.selectedID, TargetSession: x.selected, TargetCSRF: x.b.CSRF,
			Reauthentication: &oauth.AccountSelectionReauthentication{Session: fresh, CSRF: csrf}}}
}

func TestNativeSelectAccountMaxAgeZeroRechecksCurrentB2InsideOriginalWork(t *testing.T) {
	x := nativeSelectAccountFixtureProfile(t, true)
	pending, complete := x.beginFreshZero(t)
	validation := x.f.oauth.Session.Validation
	validation.Clock = nil
	signout, err := sessionpg.NewSignOutService(x.f.pool, sessionpg.SignOutServiceConfig{
		Execution:  sessionpg.IssueExecutorConfig{Repository: x.f.oauth.Session.Repository, Profile: sessionpg.IssueAdmissionConfig(x.f.oauth.Session.Profile), Coordinator: x.f.oauth.Coordinator, Authorization: x.f.oauth.Coordinator.QueryPolicy.Authorization, Clock: clock.System{}, PolicyID: "oauth-native", PolicyVersion: 9, AuditRetentionVersion: 1},
		Validation: validation, Cookie: x.f.phoneInput.signin.Issuance.Cookie, MaximumDuration: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	*x.onContinue = func() {
		id, _ := identity.NewCommandID()
		token, err := session.ParseToken(complete.AccountSelection.Reauthentication.Session.Token())
		if err != nil {
			t.Fatal(err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		out, err := signout.SignOut(x.f.ctx, session.SignOutRequest{TenantID: x.f.tenant, CommandID: id, CorrelationID: string(id), Transport: session.CredentialCookie, Credential: credential})
		if err != nil || !out.SignedOut || out.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("actual B2 signout after OAuth observation", err)
		}
	}
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("withdrawn B2 observation passed original OAuth Work", err)
	}
	x.requireUnadopted(t, pending)
}

func TestNativeSelectAccountMaxAgeZeroRequiresExplicitComposition(t *testing.T) {
	x := nativeSelectAccountFixture(t)
	request := consentPromptRequest(x.f, oauth2.GenerateVerifier())
	request.Request.Prompt, request.Request.MaxAge = "select_account", new(uint32(0))
	request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
	if out, err := x.service.Authorize(x.f.ctx, request); err == nil || out.Code != (oauth.Token{}) || out.Continuation != (oauth.Token{}) {
		t.Fatal("ordinary standalone selector silently enabled selected freshness", err)
	}
	var grants int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*) FROM oauth_store.grants`).Scan(&grants); err != nil || grants != 0 {
		t.Fatal("unselected freshness wrote a grant", err)
	}
}

func TestNativeSelectAccountMaxAgeZeroLostCommitRecoversOnlyBoundB2Metadata(t *testing.T) {
	fault := &oauthCommitFault{}
	x := nativeSelectAccountFixtureProfile(t, true, fault)
	pending, complete := x.beginFreshZero(t)
	fault.armed.Store(true)
	lost, err := x.service.Continue(x.f.ctx, complete)
	if !fault.hit.Load() || err == nil || lost.Outcome != oauth.AuthorizationUnknown || lost.CommandID == "" || lost.Code != (oauth.Token{}) || lost.Continuation != (oauth.Token{}) {
		t.Fatal("lost fresh selected COMMIT disclosed material", err)
	}
	request := oauthpg.RecoveryRequest{OperationID: "identity.oauth-server.continue", CommandID: lost.CommandID, ClientID: complete.ClientID, TenantID: x.f.tenant, Session: x.f.browser, Token: complete.Continuation, AccountSelectionSession: complete.AccountSelection.Reauthentication.Session}
	for i := 0; i < 2; i++ {
		metadata, err := x.store.Recover(x.f.ctx, request)
		if err != nil || metadata.Outcome != identity.CommitOutcomeCommitted || metadata.CommandID != lost.CommandID {
			t.Fatal("original A and bound fresh B2 did not recover metadata only", err)
		}
	}
	for _, wrong := range []auth.BearerCredential{x.selected, x.f.browser, {}} {
		request.AccountSelectionSession = wrong
		if _, err := x.store.Recover(x.f.ctx, request); err == nil {
			t.Fatal("old B1 or A recovered fresh B2's result custody")
		}
	}
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("unknown fresh selected completion reexecuted or redelivered", err)
	}
	var grants, codes int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*),(SELECT count(*) FROM oauth_store.artifacts WHERE grant_id=$1 AND kind=$2) FROM oauth_store.grants WHERE grant_id=$1`, string(pending.CommandID), int16(oauth.TokenCode)).Scan(&grants, &codes); err != nil || grants != 1 || codes != 1 {
		t.Fatal("metadata recovery duplicated original grant or code", err)
	}
}

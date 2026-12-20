//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauth "github.com/faustbrian/go-oauth-server"
	op "github.com/faustbrian/go-oauth-server/oidc"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"golang.org/x/oauth2"
)

// Native selection additionally authorizes cross-member operations; the
// session owner, not this policy, must prove actual container membership and
// each member's independent cookie/synchronizer in the same Work.
type selectAccountPolicy struct {
	original   authorization.Service
	tenant     authorization.TenantID
	onContinue *func()
}

func (p selectAccountPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Action == "identity.oauth-server.continue" && p.onContinue != nil && *p.onContinue != nil {
		run := *p.onContinue
		*p.onContinue = nil
		run()
	}
	if c.PolicyRevision == 9 && r.Tenant == p.tenant && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID != "" {
		if r.Action == "identity.session.container-enroll" || r.Action == "identity.session.select-active" || r.Action == "identity.oauth-server.continue" || r.Action == "identity.session.container-enroll.recover" || r.Action == "identity.session.select-active.recover" || r.Action == "identity.oauth-server.continue.recover" {
			if r.Resource.Type == "identity.user" && r.Resource.ID != "" || r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
	}
	return p.original.Decide(ctx, c)
}

type selectAccountFixture struct {
	f                   authenticatedPasswordFixture
	service             *oauth.Service
	child               *op.Service
	accounts            *sessionpg.AccountSetExecutor
	browser             sessionpg.AccountSetBrowser
	a, b                sessionpg.AccountSetMemberRequest
	selected            auth.BearerCredential
	selectedID          string
	store               *oauthpg.Store
	signing             *oauth.SigningService
	onContinue          *func()
	selectedSignInAgain func() (auth.BearerCredential, session.CSRFToken)
}

func nativeSelectAccountFixture(t *testing.T, faults ...*oauthCommitFault) selectAccountFixture {
	return nativeSelectAccountFixtureProfile(t, false, faults...)
}

func nativeSelectAccountFixtureProfile(t *testing.T, immediateSelectedFreshness bool, faults ...*oauthCommitFault) selectAccountFixture {
	t.Helper()
	f := passwordFixture(t, faults...)
	_, _, signing, _, _ := oidcFixture(t, &f)
	onContinue := new(func())
	policy := selectAccountPolicy{f.oauth.Coordinator.AdmissionPolicy.Authorization, authorization.TenantID(f.tenant), onContinue}
	query := kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: policy, PolicyVersion: 9}
	f.oauth.Coordinator.AdmissionPolicy, f.oauth.Coordinator.QueryPolicy = &query, &query
	counters, err := riskpg.NewRepository(f.oauth.Counters)
	if err != nil {
		t.Fatal(err)
	}
	var keyMaterial [32]byte
	if _, err := rand.Read(keyMaterial[:]); err != nil {
		t.Fatal(err)
	}
	containerKey, err := session.NewDigestKey(31, keyMaterial[:])
	clear(keyMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	maximum, _ := session.NewMaximumSessionsPolicy(3)
	accounts, err := sessionpg.NewAccountSetExecutor(f.pool, sessionpg.AccountSetExecutorConfig{
		Execution: sessionpg.IssueExecutorConfig{Repository: f.oauth.Session.Repository, Profile: sessionpg.IssueAdmissionConfig(f.oauth.Session.Profile),
			Coordinator: f.oauth.Coordinator, Authorization: policy, Clock: clock.System{}, PolicyID: "oauth-account-selection", PolicyVersion: 9, AuditRetentionVersion: 1},
		Sessions: f.oauth.Session, Origin: f.oauth.Protocol.Issuer.String(), ContainerLifetime: time.Hour,
		ContainerKeys: []session.DigestKey{containerKey}, CSRFKeys: f.oauth.CSRFKeys, MaximumSessions: maximum, Counters: counters, RequestKeys: f.oauth.RequestKeys,
	})
	if err != nil {
		t.Fatal("compose actual native account selector", err)
	}
	for _, source := range []migrations.Source{
		sessionpg.AccountSetMigrationSource{Schema: f.oauth.Session.Repository.Schema, Version: 8000},
		sessionpg.AccountSetEffectMigrationSource{Schema: f.oauth.Session.Repository.Schema, Version: 8001},
	} {
		history, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range history {
			if _, err := f.pool.Raw().Exec(f.ctx, migration.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	member := func(bearer auth.BearerCredential, csrf session.CSRFToken) sessionpg.AccountSetMemberRequest {
		token, err := session.ParseToken(bearer.Token())
		if err != nil {
			t.Fatal(err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		return sessionpg.AccountSetMemberRequest{Session: session.GetRequest{TenantID: f.tenant, Credential: credential}, CSRF: csrf}
	}
	credential, _ := session.NewSessionSetCredential()
	container, _ := identity.NewCommandID()
	browser := sessionpg.AccountSetBrowser{Scope: session.SessionSetScope{ContainerID: string(container), TenantID: f.tenant, Origin: f.oauth.Protocol.Issuer.String(), Audience: f.oauth.Session.Validation.Audience}, Credential: credential, Network: netip.MustParseAddr("192.0.2.1")}
	a := member(f.browser, f.csrf)
	firstKey, _ := identity.NewIdempotencyKey([]byte("oidc-account-first"))
	if _, err := accounts.Enroll(f.ctx, sessionpg.EnrollAccountSetRequest{Browser: browser, Joining: a, IdempotencyKey: firstKey}); err != nil {
		t.Fatal("actual original member enrollment", err)
	}
	selected, selectedCSRF, selectedSignInAgain := f.anotherUserWithReauthentication()
	b := member(selected, selectedCSRF)
	secondKey, _ := identity.NewIdempotencyKey([]byte("oidc-account-second"))
	if _, err := accounts.Enroll(f.ctx, sessionpg.EnrollAccountSetRequest{Browser: browser, Current: a, Joining: b, ExpectedSetVersion: 1, IdempotencyKey: secondKey}); err != nil {
		t.Fatal("actual second member enrollment", err)
	}
	observed, err := f.sessions.Get(f.ctx, b.Session)
	if err != nil {
		t.Fatal(err)
	}
	selectedSpec, _ := observed.Session.Bindings()
	store, err := oauthpg.NewAccountSelectionStore(f.pool, f.oauth, f.keys, accounts)
	if immediateSelectedFreshness {
		store, err = oauthpg.NewFreshAccountSelectionStore(f.pool, f.oauth, f.keys, accounts)
	}
	if err != nil {
		t.Fatal(err)
	}
	core, err := oauth.NewService(f.oauth.Protocol, oauth.Dependencies{Sessions: f.sessions, Store: store, Clients: store})
	if err != nil {
		t.Fatal(err)
	}
	var subjectKey [32]byte
	if _, err := rand.Read(subjectKey[:]); err != nil {
		t.Fatal(err)
	}
	child, err := op.NewService(op.Config{Issuer: f.oauth.Protocol.Issuer, JWKSURI: f.oauth.Protocol.Issuer.String() + "/oauth2/jwks", UserInfoEndpoint: f.oauth.Protocol.Issuer.String() + "/oauth2/userinfo", Signing: signing, SubjectKey: subjectKey, Clock: clock.System{}, MaximumDuration: 4 * time.Second}, core)
	clear(subjectKey[:])
	if err != nil {
		t.Fatal(err)
	}
	service, err := core.WithOIDC(child)
	if err != nil {
		t.Fatal(err)
	}
	return selectAccountFixture{f: f, service: service, child: child, accounts: accounts, browser: browser, a: a, b: b, selected: selected, selectedID: selectedSpec.SessionID, store: store, signing: signing, onContinue: onContinue, selectedSignInAgain: selectedSignInAgain}
}

func TestNativeOIDCSelectAccountBRequiresActualNativeSelection(t *testing.T) {
	x := nativeSelectAccountFixture(t)
	f := x.f
	verifier := oauth2.GenerateVerifier()
	request := consentPromptRequest(f, verifier)
	request.Request.Prompt = "select_account"
	request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
	pending, err := x.service.Authorize(f.ctx, request)
	if err != nil || pending.Outcome != oauth.AccountSelectionRequired || pending.Code != (oauth.Token{}) || pending.Request.Prompt != "select_account" {
		t.Fatal("original request did not retain an explicit native account-selection continuation", err)
	}
	wire, err := pending.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	complete := oauth.ContinueRequest{TenantID: f.tenant, Session: f.browser, CSRF: f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: true,
		AccountSelection: &oauth.AccountSelectionRequest{Browser: *request.AccountSelection, TargetSessionID: x.selectedID, TargetSession: x.selected, TargetCSRF: x.b.CSRF}}
	approved, err := x.service.Continue(f.ctx, complete)
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect || approved.ExpiresAt.After(pending.ExpiresAt) {
		set, _, readErr := x.accounts.ReadContainer(f.ctx, x.browser)
		binding, _ := set.Bindings()
		t.Fatalf("actual selected B did not complete original request: error=%v outcome=%d command-present=%t set-version=%d selected=%t read-error=%v", err, approved.Outcome, approved.CommandID != "", binding.Version, binding.ActiveSessionID == x.selectedID, readErr)
	}
	set, _, err := x.accounts.ReadContainer(f.ctx, x.browser)
	if err != nil {
		t.Fatal(err)
	}
	bindings, _ := set.Bindings()
	if bindings.Version != 3 || bindings.ActiveSessionID != x.selectedID {
		t.Fatal("OAuth did not use an actual committed native selection")
	}
	var selectedUser, state string
	var version int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id,state,version::integer FROM oauth_store.grants WHERE grant_id=$1`, string(pending.CommandID)).Scan(&selectedUser, &state, &version); err != nil {
		t.Fatal(err)
	}
	observed, err := f.sessions.Get(f.ctx, x.b.Session)
	if err != nil {
		t.Fatal(err)
	}
	chosen, _ := observed.Session.Bindings()
	if selectedUser != string(chosen.UserID) || state != "active" || version != 2 {
		t.Fatal("original pending grant was not adopted exactly once by the actual selected account")
	}
	if out, err := x.service.Continue(f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("selected original continuation replay disclosed a second code", err)
	}
	verifyOriginalAuthenticationOutcome(t, f, x.service, x.child, request.Request, approved, verifier, authenticationAt(t, f, x.selected), "")
}

func (x selectAccountFixture) begin(t *testing.T) (oauth.AuthorizeRequest, oauth.AuthorizeResult, oauth.ContinueRequest) {
	t.Helper()
	request := consentPromptRequest(x.f, oauth2.GenerateVerifier())
	request.Request.Prompt = "select_account"
	request.AccountSelection = &oauth.AccountSelectionBrowser{Scope: x.browser.Scope, Credential: x.browser.Credential}
	pending, err := x.service.Authorize(x.f.ctx, request)
	if err != nil || pending.Outcome != oauth.AccountSelectionRequired {
		t.Fatal("selection setup", err)
	}
	wire, err := pending.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return request, pending, oauth.ContinueRequest{TenantID: x.f.tenant, Session: x.f.browser, CSRF: x.f.csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: x.f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", Approve: true,
		AccountSelection: &oauth.AccountSelectionRequest{Browser: *request.AccountSelection, TargetSessionID: x.selectedID, TargetSession: x.selected, TargetCSRF: x.b.CSRF}}
}

func (x selectAccountFixture) requireUnadopted(t *testing.T, pending oauth.AuthorizeResult) {
	t.Helper()
	original, err := x.f.sessions.Get(x.f.ctx, x.a.Session)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := original.Session.Bindings()
	var user string
	var version, codes int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT user_id,version::integer,(SELECT count(*) FROM oauth_store.artifacts WHERE grant_id=$1 AND kind=$2) FROM oauth_store.grants WHERE grant_id=$1`, string(pending.CommandID), int16(oauth.TokenCode)).Scan(&user, &version, &codes); err != nil {
		t.Fatal(err)
	}
	if user != string(spec.UserID) || version != 1 || codes != 0 {
		t.Fatal("denied selection changed original grant or created a code")
	}
}

func TestNativeOIDCSelectAccountDeniesForeignStaleAndMissingCustody(t *testing.T) {
	for _, variant := range []string{"missing choice", "foreign container credential", "foreign origin", "foreign tenant", "wrong target synchronizer", "wrong current synchronizer", "target cookie mismatch", "foreign actual member", "unbound locator", "stale original container"} {
		t.Run(variant, func(t *testing.T) {
			x := nativeSelectAccountFixture(t)
			_, pending, complete := x.begin(t)
			switch variant {
			case "missing choice":
				complete.AccountSelection = nil
			case "foreign container credential":
				complete.AccountSelection.Browser.Credential, _ = session.NewSessionSetCredential()
			case "foreign origin":
				complete.AccountSelection.Browser.Scope.Origin = "https://foreign.invalid"
			case "foreign tenant":
				complete.AccountSelection.Browser.Scope.TenantID = "foreign"
			case "wrong target synchronizer":
				complete.AccountSelection.TargetCSRF = x.a.CSRF
			case "wrong current synchronizer":
				complete.CSRF = x.b.CSRF
			case "target cookie mismatch":
				complete.AccountSelection.TargetSession = x.f.browser
			case "foreign actual member":
				bearer, csrf := x.f.signInAgain()
				token, _ := session.ParseToken(bearer.Token())
				credential, _ := session.NewCredential(session.CredentialCookie, token)
				got, err := x.f.sessions.Get(x.f.ctx, session.GetRequest{TenantID: x.f.tenant, Credential: credential})
				if err != nil {
					t.Fatal(err)
				}
				spec, _ := got.Session.Bindings()
				complete.AccountSelection.TargetSession, complete.AccountSelection.TargetCSRF, complete.AccountSelection.TargetSessionID = bearer, csrf, spec.SessionID
			case "unbound locator":
				complete.AccountSelection.TargetSessionID = "not-an-enrolled-session"
			case "stale original container":
				key, _ := identity.NewIdempotencyKey([]byte("independent-selected-browser"))
				if _, err := x.accounts.SelectActive(x.f.ctx, sessionpg.SelectAccountSetRequest{Browser: x.browser, Current: x.a, Target: x.b, Selection: session.SelectActiveRequest{ContainerID: x.browser.Scope.ContainerID, TargetSessionID: x.selectedID, ExpectedSetVersion: 2, IdempotencyKey: key}}); err != nil {
					t.Fatal(err)
				}
			}
			out, err := x.service.Continue(x.f.ctx, complete)
			if err == nil || out.Code != (oauth.Token{}) || out.Continuation != (oauth.Token{}) {
				t.Fatal("foreign/stale selection disclosed fresh material", err)
			}
			x.requireUnadopted(t, pending)
		})
	}
}

func TestNativeOIDCSelectAccountChangedAfterCommitDeniesOriginalOAuthWork(t *testing.T) {
	x := nativeSelectAccountFixture(t)
	_, pending, complete := x.begin(t)
	*x.onContinue = func() {
		set, _, err := x.accounts.ReadContainer(x.f.ctx, x.browser)
		if err != nil {
			t.Fatal(err)
		}
		spec, _ := set.Bindings()
		if spec.Version != 3 || spec.ActiveSessionID != x.selectedID {
			t.Fatal("test did not reach actual committed source selection")
		}
		original, err := x.f.sessions.Get(x.f.ctx, x.a.Session)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := original.Session.Bindings()
		key, _ := identity.NewIdempotencyKey([]byte("independent-subsequent-selection"))
		if _, err := x.accounts.SelectActive(x.f.ctx, sessionpg.SelectAccountSetRequest{Browser: x.browser, Current: x.b, Target: x.a, Selection: session.SelectActiveRequest{ContainerID: x.browser.Scope.ContainerID, TargetSessionID: a.SessionID, ExpectedSetVersion: 3, IdempotencyKey: key}}); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("changed native selection authorized the original OAuth command", err)
	}
	x.requireUnadopted(t, pending)
	// The old source key cannot be reused for a different proposed account.
	original, _ := x.f.sessions.Get(x.f.ctx, x.a.Session)
	a, _ := original.Session.Bindings()
	complete.AccountSelection.TargetSession, complete.AccountSelection.TargetCSRF, complete.AccountSelection.TargetSessionID = x.f.browser, x.a.CSRF, a.SessionID
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("changed choice replay disclosed a code", err)
	}
	x.requireUnadopted(t, pending)
}

func TestNativeOIDCSelectAccountLostCommitRecoversOnlyOriginalMetadata(t *testing.T) {
	fault := &oauthCommitFault{}
	x := nativeSelectAccountFixture(t, fault)
	_, pending, complete := x.begin(t)
	fault.armed.Store(true)
	lost, err := x.service.Continue(x.f.ctx, complete)
	if !fault.hit.Load() || err == nil || lost.Outcome != oauth.AuthorizationUnknown || lost.CommandID == "" || lost.Code != (oauth.Token{}) || lost.Continuation != (oauth.Token{}) {
		t.Fatal("actual lost selection-continuation COMMIT did not suppress all material", err)
	}
	request := oauthpg.RecoveryRequest{OperationID: "identity.oauth-server.continue", CommandID: lost.CommandID, ClientID: complete.ClientID, TenantID: x.f.tenant, Session: x.f.browser, Token: complete.Continuation, AccountSelectionSession: x.selected}
	for i := 0; i < 2; i++ {
		metadata, err := x.store.Recover(x.f.ctx, request)
		if err != nil || metadata.Outcome != identity.CommitOutcomeCommitted || metadata.CommandID != lost.CommandID {
			t.Fatal("actual selected continuation did not recover original committed metadata only", err)
		}
	}
	for _, variant := range []string{"missing selected cookie", "wrong selected cookie", "wrong original actor", "foreign client"} {
		wrong := request
		switch variant {
		case "missing selected cookie":
			wrong.AccountSelectionSession = auth.BearerCredential{}
		case "wrong selected cookie":
			wrong.AccountSelectionSession = x.f.browser
		case "wrong original actor":
			wrong.Session = x.selected
		case "foreign client":
			wrong.ClientID = "other-public-web"
		}
		if _, err := x.store.Recover(x.f.ctx, wrong); err == nil {
			t.Fatalf("%s recovered foreign selection metadata", variant)
		}
	}
	if out, err := x.service.Continue(x.f.ctx, complete); err == nil || out.Code != (oauth.Token{}) {
		t.Fatal("unknown selection completion was reexecuted or redelivered", err)
	}
	var grants, codes int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*),(SELECT count(*) FROM oauth_store.artifacts WHERE grant_id=$1 AND kind=$2) FROM oauth_store.grants WHERE grant_id=$1`, string(pending.CommandID), int16(oauth.TokenCode)).Scan(&grants, &codes); err != nil || grants != 1 || codes != 1 {
		t.Fatal("recovery duplicated or redelivered original OAuth custody", err)
	}
	set, _, err := x.accounts.ReadContainer(x.f.ctx, x.browser)
	if err != nil {
		t.Fatal(err)
	}
	current, _ := set.Bindings()
	if current.Version != 3 || current.ActiveSessionID != x.selectedID {
		t.Fatal("metadata recovery reran or changed native selection")
	}
}

func TestNativeOIDCSelectAccountUnknownSourceRetainsOriginalOAuthCustody(t *testing.T) {
	fault := &oauthCommitFault{accountSet: true}
	x := nativeSelectAccountFixture(t, fault)
	request, pending, complete := x.begin(t)
	fault.armed.Store(true)
	lost, err := x.service.Continue(x.f.ctx, complete)
	if !fault.hit.Load() || !errors.Is(err, oauth.ErrUnavailable) || lost.Outcome != 0 || lost.CommandID != "" || lost.Code != (oauth.Token{}) || lost.Continuation != (oauth.Token{}) {
		t.Fatal("source uncertainty claimed an OAuth commit or disclosed fresh material", err)
	}
	x.requireUnadopted(t, pending)
	set, _, err := x.accounts.ReadContainer(x.f.ctx, x.browser)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := set.Bindings()
	if spec.Version != 3 || spec.ActiveSessionID != x.selectedID {
		t.Fatal("test did not lose an actual committed selection acknowledgement")
	}
	approved, err := x.service.Continue(x.f.ctx, complete)
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect || approved.Request.ClientID != request.Request.ClientID || approved.Request.RedirectURI != request.Request.RedirectURI || approved.Request.Nonce != request.Request.Nonce || approved.Request.CodeChallenge != request.Request.CodeChallenge {
		t.Fatal("same original server-key selection did not resume exact original OAuth custody", err)
	}
	set, _, err = x.accounts.ReadContainer(x.f.ctx, x.browser)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ = set.Bindings()
	if spec.Version != 3 || spec.ActiveSessionID != x.selectedID {
		t.Fatal("source reconciliation performed another native selection")
	}
	if replay, err := x.service.Continue(x.f.ctx, complete); err == nil || replay.Code != (oauth.Token{}) {
		t.Fatal("reconciled original continuation disclosed a second code", err)
	}
}

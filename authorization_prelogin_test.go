package oauthserver_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// Core composition uses the real session issuer and signing service. Only the
// native transaction/current-client seam is synthetic; PostgreSQL proves it.
type preloginStore struct {
	authorizationStore
	client                     oauth.Client
	flow                       session.PreAuthTransaction
	key                        session.DigestKey
	now                        *time.Time
	issueErr, readErr          error
	issued, checked, completed int
	signing                    *oauth.SigningService
	onBegin                    func(*oauth.AuthorizationPreloginCommand)
	disabled                   bool
}

func (s *preloginStore) AuthorizationPreloginConfigured() bool { return s != nil && !s.disabled }

type preloginIssueExecutor struct {
	session.PreAuthIssuanceExecutor
	binding func(session.PreAuthIssueCommand) identity.CommandBinding
}

func (e preloginIssueExecutor) ExecutePreAuthIssuance(_ context.Context, c session.PreAuthIssueCommand) (session.PreAuthIssueExecution, error) {
	return session.PreAuthIssueExecution{Receipt: identity.CommandResult{Binding: e.binding(c), Outcome: identity.CommitOutcomeCommitted,
		AuditEventID: "prelogin-audit", Feature: &identity.FeatureReceipt{Operation: session.PreAuthIssueOperation(), AfterVersion: 1}}}, nil
}

func (s *preloginStore) CurrentClient(_ context.Context, id string) (oauth.Client, error) {
	if id != s.client.ID {
		return oauth.Client{}, oauth.ErrInvalidClient
	}
	return oauth.ValidateClient(s.client)
}

func (*preloginStore) AuthenticateCurrentClient(context.Context, oauth.Client, oauth.ClientAuthentication) error {
	return oauth.ErrInvalidClient
}

func (s *preloginStore) BeginAuthorizationPrelogin(ctx context.Context, c oauth.AuthorizationPreloginCommand) (session.PreAuthIssueResult, error) {
	s.issued++
	if s.onBegin != nil {
		s.onBegin(&c)
	}
	if s.issueErr != nil {
		return session.PreAuthIssueResult{}, s.issueErr
	}
	clock := clockFunc(func() time.Time { return *s.now })
	config := session.PreAuthIssuerConfig{ActorID: "oauth-authorize-service", Action: session.OAuthAuthorizationPreAuthAction,
		Origin: c.Scope.Issuer, CallbackURL: c.Scope.RedirectURI, PolicyID: "prelogin-policy", PolicyVersion: 1,
		Clock: clock, MaximumDuration: time.Second, FlowTTL: 5 * time.Minute, LookupKey: s.key, TokenSize: 32, Purpose: session.PreAuthOAuthAuthorization}
	executor := preloginIssueExecutor{binding: func(command session.PreAuthIssueCommand) identity.CommandBinding {
		bound, _ := command.Record.OAuthAuthorizationBindings()
		op := session.PreAuthIssueOperation()
		return identity.CommandBinding{CommandID: command.CommandID, TenantID: bound.Transaction.Binding.Intent.TenantID,
			AnonymousFlowID: string(bound.Transaction.Binding.ID), ActorID: config.ActorID, ActorKind: authorization.SubjectServiceAccount,
			OperationID: op.OperationID, RecordID: string(bound.Transaction.Binding.ID), PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion,
			SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: command.CorrelationID}
	}}
	issuer, err := session.NewOAuthAuthorizationPreAuthIssuer(executor, config, c.Scope)
	if err != nil {
		return session.PreAuthIssueResult{}, err
	}
	command, err := identity.NewCommandID()
	if err != nil {
		return session.PreAuthIssueResult{}, err
	}
	prepared, err := issuer.PrepareOAuthAuthorization(session.PreAuthPrepareInput{CommandID: command, TenantID: c.TenantID, CorrelationID: string(command)})
	if err != nil {
		return session.PreAuthIssueResult{}, err
	}
	out, err := issuer.Issue(ctx, prepared)
	s.flow = out.Flow
	return out, err
}

func (s *preloginStore) CheckAuthorizationPrelogin(_ context.Context, c oauth.AuthorizationPreloginCheckCommand) (oauth.Client, error) {
	s.checked++
	if s.readErr != nil {
		return oauth.Client{}, s.readErr
	}
	bound, err := c.Context.Bindings()
	if err != nil {
		return oauth.Client{}, err
	}
	original, err := s.flow.OAuthAuthorizationBindings()
	if err != nil || bound.FlowID != original.Transaction.Binding.ID || bound.Scope.ClientID != s.client.ID || bound.Scope.ClientVersion != s.client.Version {
		return oauth.Client{}, oauth.ErrAccessDenied
	}
	digest, err := c.Cookie.OAuthAuthorizationPreAuthDigest(s.key, original.Transaction.Binding, original.Scope)
	if err != nil || s.flow.CheckOAuthAuthorization(*s.now, original.Transaction.Binding, original.Scope, digest) != nil {
		return oauth.Client{}, oauth.ErrAccessDenied
	}
	return oauth.ValidateClient(s.client)
}

func (s *preloginStore) AuthorizeFromPrelogin(ctx context.Context, c oauth.AuthorizationPreloginContinuationCommand) (oauth.AuthorizeResult, error) {
	s.completed++
	if _, err := s.CheckAuthorizationPrelogin(ctx, c.Prelogin); err != nil {
		return oauth.AuthorizeResult{}, err
	}
	return s.authorizationStore.Authorize(ctx, c.Authorization)
}

func preloginFixture(t *testing.T) (*oauth.AuthorizationPreloginService, *oauth.Service, *preloginStore, *sessionAccessSigningLifecycle, auth.BearerCredential, *time.Time) {
	t.Helper()
	sessions, bearer, stamp, _ := coreSessionFixture(t)
	now := new(stamp)
	config := publicReadConfig(t, stamp)
	config.Clock = clockFunc(func() time.Time { return *now })
	key, err := session.NewDigestKey(23, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	native := &preloginStore{client: publicReadClient(t, config, true), key: key, now: now}
	native.call = func(_ context.Context, c oauth.AuthorizationCommand) (oauth.AuthorizeResult, error) {
		continuation, err := oauth.NewToken()
		return oauth.AuthorizeResult{Outcome: oauth.ConsentRequired, Continuation: continuation, Request: c.Request,
			Issuer: config.Issuer, ExpiresAt: now.Add(time.Minute)}, err
	}
	core, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: native, Clients: native})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := oauth.NewSigningAuthority(config.Clock, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil || authority.AddKey("authorize-context", private) != nil {
		t.Fatal("prepare existing signer", err)
	}
	keys, err := authority.PublicKeys(t.Context())
	if err != nil || authority.Activate(keys[0].Kid) != nil {
		t.Fatal("publish existing signer", err)
	}
	lifecycle := &sessionAccessSigningLifecycle{retainedVerificationKey: retainedVerificationKey{key: keys[0]}}
	signing, err := oauth.NewSigningService(authority, lifecycle)
	if err != nil {
		t.Fatal(err)
	}
	native.signing = signing
	selected, err := oauth.NewAuthorizationPreloginService(core, signing)
	if err != nil {
		t.Fatal(err)
	}
	return selected, core, native, lifecycle, bearer, now
}

func preloginRequest(native *preloginStore) oauth.AuthorizationPreloginRequest {
	request := coreAuthorization()
	request.ClientID = native.client.ID
	return oauth.AuthorizationPreloginRequest{TenantID: "tenant", Request: request, Network: "192.0.2.1"}
}

func beginPrelogin(t *testing.T, selected *oauth.AuthorizationPreloginService, native *preloginStore) (oauth.AuthorizationPreloginResult, string, session.Token) {
	t.Helper()
	out, err := selected.Begin(t.Context(), preloginRequest(native))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := out.Context.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := out.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookie)
	if err != nil {
		t.Fatal(err)
	}
	return out, wire, token
}

func TestAuthorizationPreloginComposesOriginalIssuerSignerDisplayAndPasswordContinuation(t *testing.T) {
	selected, core, native, _, bearer, _ := preloginFixture(t)
	out, wire, cookie := beginPrelogin(t, selected, native)
	if out.Issuance.Cookie.Name != session.OAuthAuthorizationPreAuthCookieName || out.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || native.issued != 1 {
		t.Fatal("selected begin did not retain original committed cookie custody")
	}
	read := oauth.ClientGetPublicPreloginRequest{TenantID: "tenant", ClientID: native.client.ID, Context: wire, Cookie: cookie}
	public, err := selected.ClientGetPublicPrelogin(t.Context(), read)
	if err != nil || public.ClientID != native.client.ID {
		t.Fatal("original context/cookie did not admit prelogin display", err)
	}
	encoded, err := json.Marshal(public)
	if err != nil || string(encoded) != `{"client_id":"`+native.client.ID+`"}` {
		t.Fatal("prelogin projection disclosed more than client ID", err)
	}
	request := preloginRequest(native)
	legacy, err := core.Authorize(t.Context(), oauth.AuthorizeRequest{TenantID: "tenant", Request: request.Request, Network: request.Network})
	if err != nil || legacy.Outcome != oauth.LoginRequired || native.issued != 1 {
		t.Fatal("legacy anonymous authorize changed", err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	continued, err := selected.Authorize(t.Context(), oauth.AuthorizationPreloginContinueRequest{TenantID: "tenant", ClientID: native.client.ID,
		Context: wire, Cookie: cookie, Session: bearer, Origin: "https://issuer.example", CSRF: csrf, Network: "192.0.2.1"})
	if err != nil || continued.Outcome != oauth.ConsentRequired || native.completed != 1 || !reflect.DeepEqual(continued.Request, request.Request) {
		t.Fatal("password continuation changed the original OAuth request", err)
	}
}

func TestAuthorizationPreloginDeniesUnboundExpiredAndWithdrawnAuthority(t *testing.T) {
	for _, mode := range []string{"wrong cookie", "wrong client", "wrong tenant", "modified context", "expired", "key withdrawn", "client version", "native unavailable"} {
		t.Run(mode, func(t *testing.T) {
			selected, _, native, lifecycle, _, now := preloginFixture(t)
			_, wire, cookie := beginPrelogin(t, selected, native)
			request := oauth.ClientGetPublicPreloginRequest{TenantID: "tenant", ClientID: native.client.ID, Context: wire, Cookie: cookie}
			switch mode {
			case "wrong cookie":
				request.Cookie, _ = session.NewToken(32)
			case "wrong client":
				request.ClientID = "managed.bbcdefghijklmnopqrstuw"
			case "wrong tenant":
				request.TenantID = "other"
			case "modified context":
				request.Context = wire[:len(wire)-1] + "!"
			case "expired":
				*now = now.Add(5 * time.Minute)
			case "key withdrawn":
				lifecycle.denied = true
			case "client version":
				native.client.Version++
			case "native unavailable":
				native.readErr = oauth.ErrUnavailable
			}
			got, err := selected.ClientGetPublicPrelogin(t.Context(), request)
			if err == nil || got != (oauth.ClientGetPublicPreloginResult{}) {
				t.Fatal("unbound or unavailable authority exposed prelogin metadata", err)
			}
		})
	}
}

func TestAuthorizationPreloginWithholdsCookieAndContextAfterUncommittedOrSigningFailure(t *testing.T) {
	for _, mode := range []string{"native error", "signing error", "invalid redirect", "silent request"} {
		t.Run(mode, func(t *testing.T) {
			selected, _, native, lifecycle, _, _ := preloginFixture(t)
			request := preloginRequest(native)
			switch mode {
			case "native error":
				native.issueErr = oauth.ErrUnavailable
			case "signing error":
				lifecycle.reserveErr = oauth.ErrUnavailable
			case "invalid redirect":
				request.Request.RedirectURI = "https://other.example/cb"
			case "silent request":
				request.Request.Prompt = "none"
			}
			out, err := selected.Begin(t.Context(), request)
			if err == nil || !reflect.DeepEqual(out.Issuance.Cookie, http.Cookie{}) {
				t.Fatal("failed begin exposed cookie attributes", err)
			}
			if _, err := out.Context.Reveal(); !errors.Is(err, oauth.ErrInvalidRequest) {
				t.Fatal("failed begin delivered signed context", err)
			}
			if _, err := out.Issuance.Token.Reveal(); !errors.Is(err, session.ErrInvalidToken) {
				t.Fatal("failed begin delivered flow cookie", err)
			}
			if mode == "signing error" && out.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("signing failure erased original known flow commitment")
			}
			if (mode == "invalid redirect" || mode == "silent request") && native.issued != 0 {
				t.Fatal("invalid request reached native issuance")
			}
		})
	}
}

package oauthserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// AuthorizationPreloginRequest retains the original bounded authorization
// request and trusted transport tenant/network. It selects no user or command.
type AuthorizationPreloginRequest struct {
	TenantID identity.TenantID
	Request  AuthorizationRequest
	Network  string
}

// AuthorizationPreloginCommand carries original policy inputs, not authority.
// The native owner rechecks current registration and derives the same scope
// before invoking its selected session pre-auth issuer and sole coordinator.
type AuthorizationPreloginCommand struct {
	AuthorizationPreloginRequest
	Client Client
	Scope  session.OAuthAuthorizationPreAuthScope
}

// AuthorizationPreloginCheckCommand borrows actual cookie custody and sealed
// signing evidence; neither replaces the primary issued flow or client policy.
type AuthorizationPreloginCheckCommand struct {
	Context VerifiedAuthorizationContext
	Cookie  session.Token
}

// AuthorizationPreloginContinuationCommand borrows original context/cookie and
// genuine current session/CSRF custody. Native completion must reserve/consume
// the same session-owned flow with the existing OAuth interaction in one Work.
type AuthorizationPreloginContinuationCommand struct {
	Authorization AuthorizationCommand
	Prelogin      AuthorizationPreloginCheckCommand
	Origin        string
	CSRF          session.CSRFToken
}

// AuthorizationPreloginStore is additive to Store and grants no default route.
// Begin returns only the original commit-gated session issuer result. Check is
// an uncached current primary read/admission, not consumption. Completion owns
// exactly one original pre-auth transition with the existing OAuth transaction,
// audit, lifecycle and recovery. No second journal or replay cache is permitted.
type AuthorizationPreloginStore interface {
	// AuthorizationPreloginConfigured is an immutable no-I/O startup predicate.
	// A legacy native owner may implement these methods but must report false
	// unless its complete selected pre-auth profile was explicitly configured.
	AuthorizationPreloginConfigured() bool
	BeginAuthorizationPrelogin(context.Context, AuthorizationPreloginCommand) (session.PreAuthIssueResult, error)
	CheckAuthorizationPrelogin(context.Context, AuthorizationPreloginCheckCommand) (Client, error)
	AuthorizeFromPrelogin(context.Context, AuthorizationPreloginContinuationCommand) (AuthorizeResult, error)
}

// AuthorizationPreloginResult delivers context and original cookie only after
// fresh known native commitment and successful signing. Errors retain only the
// original issuance outcome metadata, never a credential or renewed flow.
type AuthorizationPreloginResult struct {
	Context  AuthorizationContext
	Issuance session.PreAuthIssueResult
}

// ClientGetPublicPreloginRequest borrows an original signed context and flow
// cookie for the exact tenant/client. It requires no session or fresh proof.
type ClientGetPublicPreloginRequest struct {
	TenantID          identity.TenantID
	ClientID, Context string
	Cookie            session.Token
}

// ClientGetPublicPreloginResult is the smaller pre-login display allowlist. It
// exposes no client class, owner, version, redirect, resource or scope metadata.
type ClientGetPublicPreloginResult struct {
	ClientID string `json:"client_id"`
}

// AuthorizationPreloginContinueRequest adds the genuine current password
// browser/session and issuer synchronizer to the original context/cookie. The
// request cannot replace any original OAuth authorization field.
type AuthorizationPreloginContinueRequest struct {
	TenantID          identity.TenantID
	ClientID, Context string
	Cookie            session.Token
	Session           auth.BearerCredential
	Origin            string
	CSRF              session.CSRFToken
	Network           string
}

// AuthorizationPreloginService explicitly composes the original OAuth service,
// session-owned pre-auth issuer/persistence and existing signing service. The
// ordinary service, Authorize/login-required response and all routes stay off.
// It borrows immutable owners and starts no goroutine or alternate state store.
type AuthorizationPreloginService struct {
	core    *Service
	signing *SigningService
	native  AuthorizationPreloginStore
}

// NewAuthorizationPreloginService selects only a complete managed-browser
// native owner and the existing current-key signer. Construction does no I/O
// and does not change core, its OIDC composition, discovery or HTTP exposure.
func NewAuthorizationPreloginService(core *Service, signing *SigningService) (*AuthorizationPreloginService, error) {
	if core == nil || core.config.ManagedClients == nil || signing == nil || !signing.VerificationConfigured() || signing.authority.maximumTTL < authorizationPreloginTTL {
		return nil, ErrInvalidRequest
	}
	native, ok := core.deps.Store.(AuthorizationPreloginStore)
	if !ok || nilDependency(native) || !native.AuthorizationPreloginConfigured() {
		return nil, ErrInvalidRequest
	}
	return &AuthorizationPreloginService{core: core, signing: signing, native: native}, nil
}

func scrubPreloginIssuance(out session.PreAuthIssueResult) session.PreAuthIssueResult {
	out.Token, out.Cookie, out.Flow = session.Token{}, http.Cookie{}, session.PreAuthTransaction{}
	return out
}

// Begin validates current managed browser policy before original native flow
// issuance. Silent and account-set interactions are not selected here. The
// context contains the exact typed request and uses the existing signing-key
// lifetime reservation, never an independent signing or replay owner.
func (s *AuthorizationPreloginService) Begin(ctx context.Context, r AuthorizationPreloginRequest) (out AuthorizationPreloginResult, err error) {
	defer func() {
		if recover() != nil {
			out.Context = AuthorizationContext{}
			out.Issuance = scrubPreloginIssuance(out.Issuance)
			err = ErrUnavailable
		}
	}()
	if s == nil || s.core == nil {
		return out, ErrInvalidRequest
	}
	ctx, stop, err := s.core.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	policy := s.core.config.ManagedClients
	if r.TenantID != policy.TenantID || !visible(r.Network, 128) || r.Request.Prompt == "none" || r.Request.Prompt == "select_account" {
		return out, ErrAccessDenied
	}
	if _, err := authorizationContextRequest(r.Request); err != nil {
		return out, err
	}
	request, client, err := s.core.validateAuthorization(ctx, r.Request)
	if err != nil {
		return out, err
	}
	if !strings.HasPrefix(client.ID, ManagedClientPrefix) || client.Workload != nil {
		return out, ErrAccessDenied
	}
	scope, err := AuthorizationPreloginScope(s.core.config.Issuer, s.core.config.Environment, client.Version, request)
	if err != nil {
		return out, err
	}
	now := s.core.config.Clock.Now()
	preview := authorizationClaims(scope, r.TenantID, "AQEBAQEBAQEBAQEBAQEBAQ", now, now.Add(authorizationPreloginTTL), request)
	if wire, err := json.Marshal(preview); err != nil || len(wire) > 8192 {
		return out, ErrInvalidRequest
	}
	r.Request = request.snapshot()
	issued, err := s.native.BeginAuthorizationPrelogin(ctx, AuthorizationPreloginCommand{AuthorizationPreloginRequest: r, Client: client.snapshot(), Scope: scope})
	out.Issuance = scrubPreloginIssuance(issued)
	if err != nil || ctx.Err() != nil {
		return out, operationError(ctx, err)
	}
	if issued.CommitOutcome != identity.CommitOutcomeCommitted || issued.Replayed {
		return out, ErrAccessDenied
	}
	bound, err := issued.Flow.OAuthAuthorizationBindings()
	if err != nil || bound.Scope != scope || bound.Transaction.Binding.Intent.TenantID != r.TenantID ||
		issued.Token == (session.Token{}) || issued.Cookie.Name != session.OAuthAuthorizationPreAuthCookieName ||
		!issued.Cookie.Secure || !issued.Cookie.HttpOnly || issued.Cookie.SameSite != http.SameSiteLaxMode || issued.Cookie.Path != "/" ||
		issued.Cookie.Domain != "" || issued.Cookie.Value != "" || issued.Cookie.MaxAge < 1 || issued.Cookie.MaxAge > 300 ||
		issued.Cookie.Expires.After(bound.Transaction.Binding.ExpiresAt) {
		return out, ErrUnavailable
	}
	claims := authorizationClaims(scope, r.TenantID, bound.Transaction.Binding.ID, bound.Transaction.Binding.IssuedAt, bound.Transaction.Binding.ExpiresAt, request)
	claimsBinding, err := claims.bindings()
	if err != nil || claimsBinding.Scope != scope {
		return out, ErrUnavailable
	}
	expires := time.Unix(claims.ExpiresAt, 0).UTC()
	if s.core.config.Clock.Now().Before(bound.Transaction.Binding.IssuedAt) || !s.core.config.Clock.Now().Before(expires) {
		return out, ErrAccessDenied
	}
	wire, err := json.Marshal(claims)
	if err != nil {
		return out, ErrUnavailable
	}
	compact, _, err := s.signing.signReservedCompact(ctx, wire, expires, authorizationContextPurpose)
	if err != nil || ctx.Err() != nil {
		return out, operationError(ctx, err)
	}
	if !s.core.config.Clock.Now().Before(expires) {
		return out, ErrAccessDenied
	}
	out.Context = AuthorizationContext{custody: &tokenState{wire: compact}}
	out.Issuance = issued
	return out, nil
}

func (s *AuthorizationPreloginService) check(ctx context.Context, r ClientGetPublicPreloginRequest) (AuthorizationPreloginCheckCommand, AuthorizationContextBindings, error) {
	proof, err := s.signing.VerifyAuthorizationContext(ctx, r.Context)
	if err != nil {
		return AuthorizationPreloginCheckCommand{}, AuthorizationContextBindings{}, operationError(ctx, err)
	}
	bound, err := proof.Bindings()
	now := s.core.config.Clock.Now()
	if err != nil || bound.TenantID != r.TenantID || r.TenantID != s.core.config.ManagedClients.TenantID ||
		bound.Scope.Issuer != s.core.config.Issuer.String() || bound.Scope.Environment != s.core.config.Environment || bound.Scope.ClientID != r.ClientID ||
		now.Before(bound.IssuedAt) || !now.Before(bound.ExpiresAt) || r.Cookie == (session.Token{}) {
		return AuthorizationPreloginCheckCommand{}, AuthorizationContextBindings{}, ErrAccessDenied
	}
	_, client, err := s.core.validateAuthorization(ctx, bound.Request)
	if err != nil || client.Version != bound.Scope.ClientVersion {
		return AuthorizationPreloginCheckCommand{}, AuthorizationContextBindings{}, ErrAccessDenied
	}
	command := AuthorizationPreloginCheckCommand{Context: proof, Cookie: r.Cookie}
	current, err := s.native.CheckAuthorizationPrelogin(ctx, command)
	if err != nil || ctx.Err() != nil {
		return AuthorizationPreloginCheckCommand{}, AuthorizationContextBindings{}, operationError(ctx, err)
	}
	current, err = s.core.publicClientRegistration(current, r.ClientID)
	if err != nil || current.Version != bound.Scope.ClientVersion || !s.core.config.Clock.Now().Before(bound.ExpiresAt) {
		return AuthorizationPreloginCheckCommand{}, AuthorizationContextBindings{}, ErrAccessDenied
	}
	return command, bound, nil
}

// ClientGetPublicPrelogin checks the original signature, cookie, issued primary
// flow and exact current registration before returning the client ID alone.
// Unknown/disabled/withdrawn authority never returns a partial projection.
func (s *AuthorizationPreloginService) ClientGetPublicPrelogin(ctx context.Context, r ClientGetPublicPreloginRequest) (out ClientGetPublicPreloginResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = ClientGetPublicPreloginResult{}, ErrUnavailable
		}
	}()
	if s == nil || s.core == nil {
		return out, ErrInvalidRequest
	}
	ctx, stop, err := s.core.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	if _, _, err := s.check(ctx, r); err != nil {
		return out, err
	}
	return ClientGetPublicPreloginResult{ClientID: r.ClientID}, nil
}

type authorizationPreloginCompletion struct {
	prelogin AuthorizationPreloginCheckCommand
	origin   string
	csrf     session.CSRFToken
}

// Authorize resumes only the signed original request using the core's current
// password-session and OIDC admission. Native completion must consume the
// original flow atomically with the existing interaction, not before or after
// that transaction. Missing login never consumes or renews the original flow.
func (s *AuthorizationPreloginService) Authorize(ctx context.Context, r AuthorizationPreloginContinueRequest) (out AuthorizeResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = AuthorizeResult{Outcome: out.Outcome, CommandID: out.CommandID}, ErrUnavailable
		}
	}()
	if s == nil || s.core == nil {
		return out, ErrInvalidRequest
	}
	ctx, stop, err := s.core.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	if r.Origin != s.core.config.Issuer.String() || r.CSRF == (session.CSRFToken{}) {
		return out, ErrAccessDenied
	}
	checked, bound, err := s.check(ctx, ClientGetPublicPreloginRequest{TenantID: r.TenantID, ClientID: r.ClientID, Context: r.Context, Cookie: r.Cookie})
	if err != nil {
		return out, err
	}
	return s.core.authorize(ctx, AuthorizeRequest{TenantID: r.TenantID, Session: r.Session, Request: bound.Request, Network: r.Network},
		&authorizationPreloginCompletion{prelogin: checked, origin: r.Origin, csrf: r.CSRF})
}

func (AuthorizationPreloginRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("AuthorizationPreloginRequest(redacted)"))
}
func (AuthorizationPreloginRequest) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (AuthorizationPreloginRequest) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }
func (AuthorizationPreloginCommand) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("AuthorizationPreloginCommand(redacted)"))
}
func (AuthorizationPreloginCommand) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (AuthorizationPreloginCommand) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }
func (AuthorizationPreloginCheckCommand) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("AuthorizationPreloginCheckCommand(redacted)"))
}
func (AuthorizationPreloginCheckCommand) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (AuthorizationPreloginCheckCommand) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }
func (AuthorizationPreloginContinuationCommand) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("AuthorizationPreloginContinuationCommand(redacted)"))
}
func (AuthorizationPreloginContinuationCommand) MarshalJSON() ([]byte, error) {
	return nil, ErrInvalidRequest
}
func (AuthorizationPreloginContinuationCommand) MarshalText() ([]byte, error) {
	return nil, ErrInvalidRequest
}
func (AuthorizationPreloginResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("AuthorizationPreloginResult(redacted)"))
}
func (AuthorizationPreloginResult) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (AuthorizationPreloginResult) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }
func (ClientGetPublicPreloginRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("ClientGetPublicPreloginRequest(redacted)"))
}
func (ClientGetPublicPreloginRequest) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (ClientGetPublicPreloginRequest) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }
func (AuthorizationPreloginContinueRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("AuthorizationPreloginContinueRequest(redacted)"))
}
func (AuthorizationPreloginContinueRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrInvalidRequest
}
func (AuthorizationPreloginContinueRequest) MarshalText() ([]byte, error) {
	return nil, ErrInvalidRequest
}
func (*AuthorizationPreloginService) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("AuthorizationPreloginService(redacted)"))
}
func (*AuthorizationPreloginService) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (*AuthorizationPreloginService) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

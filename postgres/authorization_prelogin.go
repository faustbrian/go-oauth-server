package oauthpostgres

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// AuthorizationPreloginConfig selects only the original OAuth authorization
// pre-auth profile. ActorID is its trusted service actor, not a browser user.
// LookupKeys are 1..4 dedicated retained flow-cookie keys with unique positive
// versions. Keep every outstanding flow's key; only ActiveLookupKeyVersion
// issues new cookies. Timelines, action, policy and primary owners are derived
// from Config and the published five-minute session profile, not request input.
type AuthorizationPreloginConfig struct {
	ActorID                identity.ActorID
	LookupKeys             []session.DigestKey
	ActiveLookupKeyVersion uint32
}

func (AuthorizationPreloginConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthpostgres.AuthorizationPreloginConfig(redacted)"))
}
func (AuthorizationPreloginConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (AuthorizationPreloginConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

type authorizationPreloginProfile struct {
	actor         identity.ActorID
	key           session.DigestKey
	keys          []session.DigestKey
	activeVersion uint32
}

var _ oauth.AuthorizationPreloginStore = (*Store)(nil)

// NewAuthorizationPreloginStore explicitly selects session-owned schema-4
// issuance/display/consumption with the original native OAuth authorize Work.
// Install existing pre-auth issuance and signing histories before selection.
// All readers must understand schema4; no alternate signer, journal, replay
// store, session issuer or migration is introduced. Construction does no I/O,
// policy callback or entropy generation. The borrowed pool/keyring and immutable
// configuration must outlive concurrent calls. NewStore remains unselected.
func NewAuthorizationPreloginStore(pool *database.Pool, config Config, keys *keyring.Provider, selected AuthorizationPreloginConfig) (*Store, error) {
	s, err := NewStore(pool, config, keys)
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	return selectAuthorizationPrelogin(s, selected)
}

// NewPublicBearerUserInfoAuthorizationPreloginStore composes the existing
// managed public openid-only bearer UserInfo profile with original OAuth
// pre-login issuance/display/consumption. It retains all locator, current
// client/source/consent and expiry fences from NewPublicBearerUserInfoStore.
// Neither ordinary constructor activates the other profile. Install both
// owners' existing histories; construction and borrowed resource ownership
// match those constructors and perform no I/O or credential generation.
func NewPublicBearerUserInfoAuthorizationPreloginStore(pool *database.Pool, config Config, keys *keyring.Provider, selected AuthorizationPreloginConfig) (*Store, error) {
	s, err := NewPublicBearerUserInfoStore(pool, config, keys)
	if err != nil {
		return nil, err
	}
	return selectAuthorizationPrelogin(s, selected)
}

func selectAuthorizationPrelogin(s *Store, selected AuthorizationPreloginConfig) (*Store, error) {
	if s == nil || s.config.Protocol.ManagedClients == nil || !boundedText(string(selected.ActorID), 128) || len(selected.LookupKeys) < 1 || len(selected.LookupKeys) > 4 {
		return nil, oauth.ErrInvalidRequest
	}
	profile := &authorizationPreloginProfile{actor: identity.ActorID(strings.Clone(string(selected.ActorID))), keys: slices.Clone(selected.LookupKeys)}
	// DigestKey deliberately has no public key-material/version projection.
	// Its existing lookup owner projects the version from a fixed non-issuing
	// token template. No random token, cookie or alternate digest is created.
	probe, _ := session.ParseToken("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	versions := make([]uint32, 0, len(profile.keys))
	for i, key := range profile.keys {
		projection, err := probe.Digest(key, "configuration")
		if err != nil {
			return nil, oauth.ErrInvalidRequest
		}
		for _, prior := range versions[:i] {
			if prior == projection.KeyVersion {
				return nil, oauth.ErrInvalidRequest
			}
		}
		versions = append(versions, projection.KeyVersion)
		if projection.KeyVersion == selected.ActiveLookupKeyVersion {
			profile.key = key
			profile.activeVersion = projection.KeyVersion
		}
	}
	if profile.activeVersion == 0 {
		return nil, oauth.ErrInvalidRequest
	}
	s.prelogin = profile
	// This non-issuing template validates the same original native/root issuer
	// configuration used per request, without choosing a real registered client.
	scope := session.OAuthAuthorizationPreAuthScope{Issuer: s.config.Protocol.Issuer.String(), Environment: s.config.Protocol.Environment,
		ClientID: "configuration", ClientVersion: 1, RedirectURI: s.config.Protocol.ManagedClients.Redirects[0], RequestDigest: [32]byte{1}}
	if _, err := s.authorizationPreloginIssuer(scope); err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	return s, nil
}

// AuthorizationPreloginConfigured is the immutable no-I/O selection predicate.
// It describes complete native composition, not installation or live readiness.
func (s *Store) AuthorizationPreloginConfigured() bool {
	return s != nil && s.prelogin != nil && s.prelogin.activeVersion != 0 && len(s.prelogin.keys) != 0
}

func (s *Store) authorizationPreloginIssuer(scope session.OAuthAuthorizationPreAuthScope) (*session.PreAuthIssuer, error) {
	if s == nil || s.prelogin == nil {
		return nil, oauth.ErrInvalidRequest
	}
	c := s.config
	policy := c.Coordinator.AdmissionPolicy
	executor, err := sessionpg.NewOAuthAuthorizationPreAuthIssueExecutor(s.pool, sessionpg.PreAuthIssueExecutorConfig{Repository: c.Session.Repository,
		Coordinator: c.Coordinator, Authorization: policy.Authorization, Clock: c.Protocol.Clock, ActorID: s.prelogin.actor,
		Action: session.OAuthAuthorizationPreAuthAction, Origin: scope.Issuer, CallbackURL: scope.RedirectURI,
		PolicyID: c.PolicyID, PolicyVersion: policy.PolicyVersion, AuditRetentionVersion: 1, Purpose: session.PreAuthOAuthAuthorization}, scope)
	if err != nil {
		return nil, err
	}
	return session.NewOAuthAuthorizationPreAuthIssuer(executor, session.PreAuthIssuerConfig{ActorID: s.prelogin.actor,
		Action: session.OAuthAuthorizationPreAuthAction, Origin: scope.Issuer, CallbackURL: scope.RedirectURI,
		PolicyID: c.PolicyID, PolicyVersion: policy.PolicyVersion, Clock: c.Protocol.Clock, MaximumDuration: c.Protocol.MaximumDuration,
		FlowTTL: 5 * time.Minute, LookupKey: s.prelogin.key, TokenSize: 32, Purpose: session.PreAuthOAuthAuthorization}, scope)
}

// BeginAuthorizationPrelogin retains the original selected issuance coordinator
// and commit-gated cookie custody. It grants no login, signed context or OAuth
// grant. The root signs only after this fresh known commitment is returned.
func (s *Store) BeginAuthorizationPrelogin(ctx context.Context, c oauth.AuthorizationPreloginCommand) (session.PreAuthIssueResult, error) {
	ctx, stop, err := s.bounded(ctx)
	if err != nil {
		return session.PreAuthIssueResult{}, err
	}
	defer stop()
	if !s.AuthorizationPreloginConfigured() || c.TenantID != s.config.Protocol.ManagedClients.TenantID || !boundedText(c.Network, 128) {
		return session.PreAuthIssueResult{}, oauth.ErrAccessDenied
	}
	client, err := s.checkedClient(ctx, c.Client)
	if err != nil {
		return session.PreAuthIssueResult{}, err
	}
	scope, err := s.authorizationPreloginScope(c.Request, client)
	if err != nil || scope != c.Scope {
		return session.PreAuthIssueResult{}, oauth.ErrAccessDenied
	}
	issuer, err := s.authorizationPreloginIssuer(scope)
	if err != nil {
		return session.PreAuthIssueResult{}, oauth.ErrInvalidRequest
	}
	command, err := identity.NewCommandID()
	if err != nil {
		return session.PreAuthIssueResult{}, oauth.ErrUnavailable
	}
	prepared, err := issuer.PrepareOAuthAuthorization(session.PreAuthPrepareInput{CommandID: command, TenantID: c.TenantID, CorrelationID: string(command)})
	if err != nil {
		return session.PreAuthIssueResult{}, oauth.ErrInvalidRequest
	}
	return issuer.Issue(ctx, prepared)
}

func (s *Store) authorizationPreloginScope(request oauth.AuthorizationRequest, client oauth.Client) (session.OAuthAuthorizationPreAuthScope, error) {
	if !s.managedID(client.ID) || client.Workload != nil || request.ClientID != client.ID || request.Resource != client.Resource ||
		!slices.Contains(client.Redirects, request.RedirectURI) || !scopeSubset(request.Scopes, client.Scopes) || request.Prompt == "none" || request.Prompt == "select_account" {
		return session.OAuthAuthorizationPreAuthScope{}, oauth.ErrAccessDenied
	}
	return oauth.AuthorizationPreloginScope(s.config.Protocol.Issuer, s.config.Protocol.Environment, client.Version, request)
}

// AuthorizeFromPrelogin adds only original flow consumption to Authorize's
// existing current-client/password-session/OIDC and sole Work path. The context
// and cookie are not a browser credential, and request fields cannot be replaced.
func (s *Store) AuthorizeFromPrelogin(ctx context.Context, c oauth.AuthorizationPreloginContinuationCommand) (oauth.AuthorizeResult, error) {
	if !s.AuthorizationPreloginConfigured() || c.Origin != s.config.Protocol.Issuer.String() || c.CSRF == (session.CSRFToken{}) {
		return oauth.AuthorizeResult{}, oauth.ErrAccessDenied
	}
	return s.authorize(ctx, c.Authorization, &c)
}

// CheckAuthorizationPrelogin is an uncached primary display observation, never
// protected admission. It checks the original sealed context and cookie against
// the selected issued-state/time owner and exact current registration. A later
// consumption can race this read; all effects still require locked Work checks.
func (s *Store) CheckAuthorizationPrelogin(ctx context.Context, c oauth.AuthorizationPreloginCheckCommand) (oauth.Client, error) {
	ctx, stop, err := s.bounded(ctx)
	if err != nil {
		return oauth.Client{}, err
	}
	defer stop()
	if !s.AuthorizationPreloginConfigured() {
		return oauth.Client{}, oauth.ErrAccessDenied
	}
	bound, err := c.Context.Bindings()
	if err != nil {
		return oauth.Client{}, oauth.ErrAccessDenied
	}
	started, now := c.Context.ReadStartedAt(), s.now()
	if started.IsZero() || now.Before(started) || !now.Before(started.Add(s.config.Protocol.MaximumDuration)) {
		return oauth.Client{}, oauth.ErrAccessDenied
	}
	client, err := s.CurrentClient(ctx, bound.Scope.ClientID)
	if err != nil {
		return oauth.Client{}, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	scope, err := s.authorizationPreloginScope(bound.Request, client)
	if err != nil || scope != bound.Scope || bound.TenantID != s.config.Protocol.ManagedClients.TenantID {
		return oauth.Client{}, oauth.ErrAccessDenied
	}
	flow, err := sessionpg.ObserveIssuedOAuthAuthorizationPreAuth(ctx, s.pool.Raw(), s.config.Session.Repository, bound.TenantID, bound.FlowID, bound.Scope)
	if err != nil {
		return oauth.Client{}, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if _, err := s.authorizationPreloginRecord(bound, flow, c.Cookie, c.Context.KeyID(), s.now()); err != nil {
		return oauth.Client{}, err
	}
	if _, err := s.VerificationSigningKey(ctx, c.Context.KeyID()); err != nil {
		return oauth.Client{}, err
	}
	current, err := s.checkedClient(ctx, client)
	if err != nil {
		return oauth.Client{}, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if !s.now().Before(started.Add(s.config.Protocol.MaximumDuration)) || !s.now().Before(bound.ExpiresAt) {
		return oauth.Client{}, oauth.ErrAccessDenied
	}
	return current, nil
}

// Only non-wire immutable metadata enters the existing encrypted preparation.
// Actual cookie, context proof and CSRF custody remain invocation-local.
type authorizationPreloginInput struct {
	FlowID              identity.PreAuthTransactionID
	SigningKeyID        string
	IssuedAt, ExpiresAt time.Time
	CookieKeyVersion    uint32
	CookieSum           [32]byte
}

func (s *Store) authorizationPreloginRecord(bound oauth.AuthorizationContextBindings, flow session.PreAuthTransaction, cookie session.Token, signingKey string, now time.Time) (authorizationPreloginInput, error) {
	deny := func() (authorizationPreloginInput, error) { return authorizationPreloginInput{}, oauth.ErrAccessDenied }
	if s == nil || s.prelogin == nil || s.config.Protocol.ManagedClients == nil || s.config.Coordinator.AdmissionPolicy == nil ||
		bound.TenantID != s.config.Protocol.ManagedClients.TenantID || bound.Scope.Issuer != s.config.Protocol.Issuer.String() ||
		bound.Scope.Environment != s.config.Protocol.Environment || !boundedText(signingKey, 128) ||
		now.Before(bound.IssuedAt) || !now.Before(bound.ExpiresAt) {
		return deny()
	}
	scope, err := oauth.AuthorizationPreloginScope(s.config.Protocol.Issuer, s.config.Protocol.Environment, bound.Scope.ClientVersion, bound.Request)
	if err != nil || scope != bound.Scope {
		return deny()
	}
	original, err := flow.OAuthAuthorizationBindings()
	if err != nil || original.Scope != scope || original.Transaction.Binding.IssuedAt.Truncate(time.Second) != bound.IssuedAt ||
		original.Transaction.Binding.ExpiresAt.Truncate(time.Second) != bound.ExpiresAt {
		return deny()
	}
	expected := original.Transaction.Binding
	expected.ID = bound.FlowID
	expected.Intent.TenantID = bound.TenantID
	expected.Intent.Action = session.OAuthAuthorizationPreAuthAction
	expected.Intent.Purpose = session.PreAuthOAuthAuthorization
	expected.Intent.Origin = s.config.Protocol.Issuer.String()
	expected.Intent.CallbackURL = bound.Request.RedirectURI
	expected.Intent.PolicyID = s.config.PolicyID
	expected.Intent.PolicyVersion = s.config.Coordinator.AdmissionPolicy.PolicyVersion
	var digest session.TokenDigest
	for _, key := range s.prelogin.keys {
		candidate, err := cookie.OAuthAuthorizationPreAuthDigest(key, expected, scope)
		if err == nil && candidate.KeyVersion == original.Transaction.Cookie.KeyVersion {
			digest = candidate
			break
		}
	}
	if flow.CheckOAuthAuthorization(now, expected, scope, digest) != nil {
		return deny()
	}
	return authorizationPreloginInput{FlowID: bound.FlowID, SigningKeyID: signingKey, IssuedAt: bound.IssuedAt,
		ExpiresAt: bound.ExpiresAt, CookieKeyVersion: digest.KeyVersion, CookieSum: digest.Sum}, nil
}

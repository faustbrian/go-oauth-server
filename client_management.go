package oauthserver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authv3 "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// ManagedClientPrefix reserves one server-owned namespace. Selected registries
// never fall back to static configuration for any ID in this namespace.
const ManagedClientPrefix = "managed."

// ErrClientConflict means a request key already names another management intent.
var ErrClientConflict = errors.New("oauthserver: client request conflict")

// ManagedClientPolicy fixes the only supported immutable platform owner,
// management tenant and exact redirect/OAuth-scope ceilings. It selects no
// administrator: each call must authorize the genuine current human separately.
type ManagedClientPolicy struct {
	Owner     Owner
	TenantID  identity.TenantID
	Redirects []string
	// PostLogoutRedirects is an independent exact ceiling, never inferred from Redirects.
	PostLogoutRedirects []string
	Scopes              ScopeCatalog
	// PublicClients permits managed none-authenticated human-web registrations.
	// Zero retains confidential-only management; native storage needs its
	// separately installed forward history before selecting this capability.
	PublicClients bool `json:",omitempty"`
	// DynamicRegistration selects finite native RFC7591 browser registration;
	// confidential Basic requires its separate explicit selection. Nil retains
	// manager-only creation and advertises no registration.
	DynamicRegistration *DynamicRegistrationPolicy `json:",omitempty"`
	// PublicOIDC separately permits openid-only managed public browser clients
	// with the existing default public subject. It requires PublicClients and
	// configured OIDCScopes containing openid. Creation, private reads,
	// authorization and token issuance require the composed OIDC extension;
	// the actual child still reads trusted UserInfoSource through its original
	// core. OAuth Scopes and retained policy stay unchanged.
	PublicOIDC bool `json:",omitempty"`
	// PublicOIDCUpdates separately selects redirect/post-logout replacement for
	// existing default-subject, openid-only public browser registrations. It
	// requires PublicOIDC/PublicClients and grants no management authority.
	// Zero preserves the original OAuth-only update contract and policy bytes.
	PublicOIDCUpdates bool `json:",omitempty"`
	// PublicOIDCClaimsUpdates additionally selects metadata replacement within
	// the existing exact PublicOIDCScopes ceiling. It requires PublicOIDCUpdates
	// and preserves the public/default-subject class and no-secret custody.
	PublicOIDCClaimsUpdates bool `json:",omitempty"`
	// PublicOIDCScopes optionally selects an exact additional scope ceiling for
	// default-subject public browser clients. It requires PublicOIDC, includes
	// openid, and may additionally contain profile, email and phone. Nil retains
	// openid-only admission; child/native claim custody remains independently required.
	PublicOIDCScopes []string `json:",omitempty"`
	// ConfidentialOIDC independently permits openid-only managed confidential
	// browser clients using their existing Basic secret custody and default public
	// subject. It requires configured OIDCScopes containing openid, not PublicClients.
	// Creation, private reads, authorization and issuance require OIDC composition.
	ConfidentialOIDC bool `json:",omitempty"`
	// ConfidentialOIDCScopes optionally selects an exact ceiling containing
	// openid and at most one of profile, email or phone for default-subject Basic
	// browser clients. It requires ConfidentialOIDC and configured OIDCScopes
	// containing every selected scope. Nil preserves openid-only admission;
	// native claim custody and child composition remain independently required.
	// It selects no public claims, combined claims or metadata updates by itself.
	ConfidentialOIDCScopes []string `json:",omitempty"`
	// ConfidentialOIDCUpdates separately selects redirect/post-logout replacement
	// of existing Basic, default-subject, openid-only browser registrations. It
	// requires ConfidentialOIDC, never changes secret custody or grants manager
	// authority, and zero preserves existing policy bytes and update denial.
	ConfidentialOIDCUpdates bool `json:",omitempty"`
	// ConfidentialOIDCClaimsUpdates additionally selects metadata replacement
	// within ConfidentialOIDCScopes for existing default-subject Basic browser
	// clients. It requires ConfidentialOIDCUpdates and that creation ceiling;
	// it never changes authentication, subject policy or secret generations.
	ConfidentialOIDCClaimsUpdates bool `json:",omitempty"`
	// ConfidentialPairwiseUpdates additionally selects existing single-host
	// pairwise registrations from PairwiseRegistrations. It requires
	// ConfidentialOIDCUpdates and never changes the original subject policy.
	ConfidentialPairwiseUpdates bool `json:",omitempty"`
	// PairwiseRegistrations is an explicit trusted ceiling for confidential,
	// openid-only single-host registrations. It requires ConfidentialOIDC and
	// selects no key material or subject derivation. Nil retains default subjects.
	PairwiseRegistrations []OIDCSubjectRegistration `json:",omitempty"`
	// PublicPairwiseRegistrations independently selects exact public, openid-only
	// single-host registrations. It requires PublicClients and PublicOIDC; nil
	// preserves the existing public-default and confidential-only selections.
	PublicPairwiseRegistrations []OIDCSubjectRegistration `json:",omitempty"`
	// PublicPairwiseUpdates additionally selects redirect/post-logout replacement
	// for existing public, openid-only single-host pairwise registrations. It
	// requires PublicOIDCUpdates and PublicPairwiseRegistrations, preserves the
	// original subject registration and selects no secret or manager authority.
	PublicPairwiseUpdates bool `json:",omitempty"`
	// DeviceAuthorization is an explicit ceiling for newly managed device
	// registrations; false preserves the existing browser-only namespace.
	DeviceAuthorization bool
	// Workloads is an optional exact trusted ceiling for managed confidential
	// machine registrations. Each entry binds this management tenant, service
	// account and access lifetime; construction snapshots independent scalars.
	Workloads []*Workload `json:",omitempty"`
}

func (p ManagedClientPolicy) validated(c Config) (ManagedClientPolicy, error) {
	var workloadErr error
	p.Workloads, workloadErr = p.validatedWorkloads(c.AccessTTL)
	if workloadErr != nil {
		return ManagedClientPolicy{}, workloadErr
	}
	redirects, err := NewRedirectPolicy(p.Redirects)
	if err != nil || !identifier(p.Owner.PlatformID()) || !identifier(string(p.TenantID)) || len(p.Scopes.values) == 0 || hasExtensionScope(p.Scopes.values) || !scopeSubset(p.Scopes.values, c.Scopes.values) {
		return ManagedClientPolicy{}, ErrInvalidRequest
	}
	if p.PublicOIDC && (!p.PublicClients || !c.OIDCScopes.Contains("openid")) {
		return ManagedClientPolicy{}, ErrInvalidRequest
	}
	if p.PublicOIDCUpdates && !p.PublicOIDC {
		return ManagedClientPolicy{}, ErrInvalidRequest
	}
	if p.PublicOIDCClaimsUpdates && (!p.PublicOIDCUpdates || len(p.PublicOIDCScopes) == 0) {
		return ManagedClientPolicy{}, ErrInvalidRequest
	}
	if p.ConfidentialOIDC && !c.OIDCScopes.Contains("openid") {
		return ManagedClientPolicy{}, ErrInvalidRequest
	}
	if p.ConfidentialOIDCUpdates && !p.ConfidentialOIDC {
		return ManagedClientPolicy{}, ErrInvalidRequest
	}
	if p.ConfidentialOIDCClaimsUpdates && (!p.ConfidentialOIDCUpdates || len(p.ConfidentialOIDCScopes) == 0) {
		return ManagedClientPolicy{}, ErrInvalidRequest
	}
	if p.ConfidentialPairwiseUpdates && (!p.ConfidentialOIDCUpdates || len(p.PairwiseRegistrations) == 0) {
		return ManagedClientPolicy{}, ErrInvalidRequest
	}
	if p.PublicPairwiseUpdates && (!p.PublicOIDCUpdates || len(p.PublicPairwiseRegistrations) == 0) {
		return ManagedClientPolicy{}, ErrInvalidRequest
	}
	if len(p.PublicOIDCScopes) != 0 {
		if !p.PublicOIDC || len(p.PublicOIDCScopes) > 4 {
			return ManagedClientPolicy{}, ErrInvalidRequest
		}
		values, err := validatedScopes(p.PublicOIDCScopes)
		if err != nil || !managedPublicClaimScopes(false, values) || !scopeSubset(values, c.OIDCScopes.values) {
			return ManagedClientPolicy{}, ErrInvalidRequest
		}
		p.PublicOIDCScopes = values
	}
	if len(p.ConfidentialOIDCScopes) != 0 {
		if !p.ConfidentialOIDC || len(p.ConfidentialOIDCScopes) > 2 {
			return ManagedClientPolicy{}, ErrInvalidRequest
		}
		values, err := validatedScopes(p.ConfidentialOIDCScopes)
		if err != nil || !managedConfidentialClaimScopes(false, values) || !scopeSubset(values, c.OIDCScopes.values) {
			return ManagedClientPolicy{}, ErrInvalidRequest
		}
		p.ConfidentialOIDCScopes = values
	}
	// Match Config's bounded startup client catalog: each exact registration is
	// a trusted selection, not an unbounded request-controlled policy search.
	if len(p.PairwiseRegistrations) != 0 && !p.ConfidentialOIDC || len(p.PublicPairwiseRegistrations) != 0 && !p.PublicOIDC {
		return ManagedClientPolicy{}, ErrInvalidRequest
	}
	for _, registrations := range [][]OIDCSubjectRegistration{p.PairwiseRegistrations, p.PublicPairwiseRegistrations} {
		if len(registrations) > 64 {
			return ManagedClientPolicy{}, ErrInvalidRequest
		}
		for i, registration := range registrations {
			if !singleHostManagedPairwise(&registration) || slices.Contains(registrations[:i], registration) {
				return ManagedClientPolicy{}, ErrInvalidRequest
			}
		}
	}
	p.PairwiseRegistrations = slices.Clone(p.PairwiseRegistrations)
	p.PublicPairwiseRegistrations = slices.Clone(p.PublicPairwiseRegistrations)
	p.Redirects = slices.Clone(redirects.targets)
	if p.DynamicRegistration != nil {
		profile, err := p.DynamicRegistration.validated(p, c.Issuer)
		if err != nil {
			return ManagedClientPolicy{}, err
		}
		p.DynamicRegistration = &profile
	}
	if len(p.PostLogoutRedirects) != 0 {
		logout, err := NewRedirectPolicy(p.PostLogoutRedirects)
		if err != nil {
			return ManagedClientPolicy{}, ErrInvalidRequest
		}
		p.PostLogoutRedirects = slices.Clone(logout.targets)
	}
	for _, client := range c.Clients {
		if strings.HasPrefix(client.ID, ManagedClientPrefix) {
			return ManagedClientPolicy{}, ErrInvalidRequest
		}
	}
	return p, nil
}

// AllowsRegistrationScopes checks immutable scope/class ceilings only, never
// registration existence, authentication or management authority. OAuth-only
// registrations retain Scopes; PublicOIDC and ConfidentialOIDC independently
// select openid for their browser class. Only the explicit PublicOIDCScopes
// ceiling additionally selects public account-claim scopes. The independent
// ConfidentialOIDCScopes ceiling selects one confidential profile, email or phone
// addition; neither ceiling selects device claims.
// Native registries use this same admission rule on every restored projection.
func (p ManagedClientPolicy) AllowsRegistrationScopes(public, device bool, scopes []string) bool {
	values, err := validatedScopes(scopes)
	if err != nil || public && !p.PublicClients || device && !p.DeviceAuthorization {
		return false
	}
	if hasExtensionScope(values) {
		if public && p.PublicOIDC {
			return minimalManagedBrowserOIDC(device, values) || len(p.PublicOIDCScopes) != 0 && managedPublicClaimScopes(device, values) && scopeSubset(values, p.PublicOIDCScopes)
		}
		if public || !p.ConfidentialOIDC {
			return false
		}
		if minimalManagedBrowserOIDC(device, values) {
			return true
		}
		return len(p.ConfidentialOIDCScopes) != 0 && managedConfidentialClaimScopes(device, values) && scopeSubset(values, p.ConfidentialOIDCScopes)
	}
	return scopeSubset(values, p.Scopes.values)
}

func minimalManagedBrowserOIDC(device bool, scopes []string) bool {
	return !device && len(scopes) == 1 && scopes[0] == "openid"
}

func managedConfidentialClaimScopes(device bool, scopes []string) bool {
	if minimalManagedBrowserOIDC(device, scopes) {
		return true
	}
	if device || len(scopes) != 2 || !slices.Contains(scopes, "openid") {
		return false
	}
	return slices.Contains(scopes, "profile") || slices.Contains(scopes, "email") || slices.Contains(scopes, "phone")
}

// This finite registration profile selects scope names, not claim meanings.
// OIDC Core1.0 errata2 sections5.1/5.4 and the composed child retain projection
// ownership; address/offline/custom scopes are not selected by this profile.
func managedPublicClaimScopes(device bool, scopes []string) bool {
	if device || len(scopes) < 1 || len(scopes) > 4 || !slices.Contains(scopes, "openid") {
		return false
	}
	for _, scope := range scopes {
		switch scope {
		case "openid", "profile", "email", "phone":
		default:
			return false
		}
	}
	return true
}

// AllowsRegistration checks exact immutable class/scope/subject ceilings. It
// does not establish manager authority, key custody or durable registration.
// Nil subject registration retains the original default-subject selection.
func (p ManagedClientPolicy) AllowsRegistration(public, device bool, scopes []string, registration *OIDCSubjectRegistration) bool {
	if !p.AllowsRegistrationScopes(public, device, scopes) {
		return false
	}
	if registration == nil {
		return true
	}
	registrations := p.PairwiseRegistrations
	if public {
		registrations = p.PublicPairwiseRegistrations
	}
	return minimalManagedBrowserOIDC(device, scopes) && singleHostManagedPairwise(registration) && slices.Contains(registrations, *registration)
}

func singleHostManagedPairwise(registration *OIDCSubjectRegistration) bool {
	return registration != nil && registration.valid() && registration.kind == "pairwise" && registration.uri == ""
}

// CurrentClientRegistry is a trusted optional native current-client owner, not
// caller-provided authentication. Each read/authentication must fence actual
// status/version/owner and never cache positives or fall back on tombstones.
// Static clients remain owned by Config; only ManagedClientPrefix is delegated.
type CurrentClientRegistry interface {
	CurrentClient(context.Context, string) (Client, error)
	AuthenticateCurrentClient(context.Context, Client, ClientAuthentication) error
}

// ClientManagementRequest borrows genuine browser/CSRF custody. Create accepts
// no ID/version; the native owner allocates both once. Public=true selects none
// without a secret; Public=false selects Basic confidential custody. Delete accepts only ID/version
// and no registration edits. Owner/tenant are exact preconditions, not overrides.
// RequestKey is correlation only and never authenticates a manager.
// When embedded in ClientUpdateRequest, Public instead names the expected
// immutable registration class; the update never changes that class.
type ClientManagementRequest struct {
	Owner               Owner
	TenantID            identity.TenantID
	Session             auth.BearerCredential
	CSRF                session.CSRFToken
	Origin, Network     string
	RequestKey          identity.IdempotencyKey
	ClientID            string
	Version             uint64
	Public              bool
	DeviceAuthorization bool
	Redirects, Scopes   []string
	PostLogoutRedirects []string
	// SubjectRegistration selects only an exact member of the client class's
	// trusted pairwise allowlist. Nil preserves default subjects. Delete accepts
	// no registration edits.
	SubjectRegistration *OIDCSubjectRegistration
	// Workload selects an exact trusted machine registration. It is create-only
	// and cannot be mixed with browser, public, device or OIDC registration.
	Workload *Workload
}

func (ClientManagementRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("ClientManagementRequest(redacted)"))
}
func (ClientManagementRequest) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (ClientManagementRequest) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// ClientManagementExecution carries original sealed custody, not a permission
// assertion. Native owners repeat real current actor, exact platform-owner
// authorization, session/CSRF and original sensitive-proof fences inside Work.
type ClientManagementExecution struct {
	Request ClientManagementRequest
	Session session.GetResult
	Delete  bool
}

func (ClientManagementExecution) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("ClientManagementExecution(redacted)"))
}
func (ClientManagementExecution) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (ClientManagementExecution) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// ValidateAt checks only original sealed admission and the sensitive 15-minute
// password age; current native authority, authorization and CSRF remain required.
func (e ClientManagementExecution) ValidateAt(now time.Time) error {
	if e.Session.ValidateAt(now) != nil {
		return ErrAccessDenied
	}
	b, err := e.Session.Session.Bindings()
	if err != nil || b.TenantID != e.Request.TenantID || b.Authentication.Kind != session.AuthenticationVerified || b.Authentication.Proof.Method != "password" || b.Authentication.Proof.Assurance != authv3.AssuranceSingleFactor {
		return ErrAccessDenied
	}
	a, err := b.Authority.Bindings()
	if err != nil || a.Organization.Present || a.Factor.Present || a.Passkey.Present {
		return ErrAccessDenied
	}
	life, err := e.Session.Session.Lifetime(now)
	completed := b.Authentication.Proof.IssuedAt
	if err != nil || !life.Fresh || completed.After(now) || !now.Before(completed.Add(15*time.Minute)) {
		return ErrAccessDenied
	}
	return nil
}

// ClientManagementResult returns metadata only except a fresh known committed
// confidential creation's reveal-once Secret. Public creation and
// retry/recovery/unknown never deliver a secret.
type ClientManagementResult struct {
	Client     Client
	Secret     Token
	Completion Completion
}

func (ClientManagementResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("ClientManagementResult(redacted)"))
}
func (ClientManagementResult) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (ClientManagementResult) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// ClientManager is additive; existing Store implementations remain unchanged.
type ClientManager interface {
	ManageClient(context.Context, ClientManagementExecution) (ClientManagementResult, error)
}

// ClientCreate selects public or confidential creation under current platform-owner policy.
func (s *Service) ClientCreate(ctx context.Context, r ClientManagementRequest) (ClientManagementResult, error) {
	return s.manageClient(ctx, r, false)
}

// ClientDelete terminally withdraws one exact managed client/version.
func (s *Service) ClientDelete(ctx context.Context, r ClientManagementRequest) (ClientManagementResult, error) {
	return s.manageClient(ctx, r, true)
}
func (s *Service) manageClient(ctx context.Context, r ClientManagementRequest, remove bool) (out ClientManagementResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = ClientManagementResult{Completion: Completion{Outcome: identity.CommitOutcomeUnknown}}, ErrUnavailable
		}
	}()
	ctx, stop, err := s.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	if s.config.ManagedClients == nil {
		return out, ErrAccessDenied
	}
	p := s.config.ManagedClients
	if !remove && r.Workload != nil {
		r, err = ValidateWorkloadClientManagementRequest(r, *p, s.config.Issuer)
	} else if !remove && r.SubjectRegistration != nil {
		r, err = ValidatePairwiseClientManagementRequest(r, *p, s.config.Issuer)
	} else {
		r, err = ValidateClientManagementRequest(r, remove, *p, s.config.Issuer)
	}
	if err != nil {
		return out, err
	}
	if hasExtensionScope(r.Scopes) && nilDependency(s.deps.OIDC) {
		return out, ErrAccessDenied
	}
	manager, ok := s.deps.Store.(ClientManager)
	if !ok || nilDependency(manager) {
		return out, ErrAccessDenied
	}
	observed, err := s.source(ctx, r.TenantID, r.Session)
	if err != nil {
		return out, err
	}
	e := ClientManagementExecution{Request: r, Session: observed, Delete: remove}
	if e.ValidateAt(s.config.Clock.Now()) != nil {
		return out, ErrAccessDenied
	}
	out, err = manager.ManageClient(ctx, e)
	if err != nil || ctx.Err() != nil {
		if ctx.Err() != nil {
			return ClientManagementResult{Completion: out.Completion}, ctx.Err()
		}
		if out.Completion.Outcome == identity.CommitOutcomeConflict {
			return ClientManagementResult{Completion: out.Completion}, ErrClientConflict
		}
		return ClientManagementResult{Completion: out.Completion}, operationError(ctx, err)
	}
	if e.ValidateAt(s.config.Clock.Now()) != nil {
		return ClientManagementResult{Completion: out.Completion}, ErrAccessDenied
	}
	if r.Public || remove || out.Completion.Replayed || out.Completion.Outcome != identity.CommitOutcomeCommitted {
		out.Secret = Token{}
	}
	return out, nil
}

// ValidateClientManagementRequest copies the original default-subject variants
// and checks immutable preconditions, never authentication or authorization.
// It rejects subject registrations so existing native writers cannot accept a
// new field they would discard before persistence.
func ValidateClientManagementRequest(r ClientManagementRequest, remove bool, p ManagedClientPolicy, issuer Issuer) (ClientManagementRequest, error) {
	if r.SubjectRegistration != nil {
		return ClientManagementRequest{}, ErrInvalidRequest
	}
	return validateClientManagementRequest(r, remove, p, issuer)
}

// ValidatePairwiseClientManagementRequest is the explicit create-only adapter
// opt-in for exact trusted class-bound single-host pairwise registration. New
// native owners must preserve this registration in their existing preparation
// and persistence. It grants no manager authority or key/binding custody.
func ValidatePairwiseClientManagementRequest(r ClientManagementRequest, p ManagedClientPolicy, issuer Issuer) (ClientManagementRequest, error) {
	if r.SubjectRegistration == nil {
		return ClientManagementRequest{}, ErrInvalidRequest
	}
	return validateClientManagementRequest(r, false, p, issuer)
}

func validateClientManagementRequest(r ClientManagementRequest, remove bool, p ManagedClientPolicy, issuer Issuer) (ClientManagementRequest, error) {
	if r.Workload != nil {
		return ClientManagementRequest{}, ErrInvalidRequest
	}
	if err := validateClientManagementBinding(r, p, issuer); err != nil {
		return ClientManagementRequest{}, err
	}
	if remove {
		if r.Public {
			return ClientManagementRequest{}, ErrAccessDenied
		}
		if !strings.HasPrefix(r.ClientID, ManagedClientPrefix) || !identifier(r.ClientID) || r.Version == 0 || r.Version == ^uint64(0) || len(r.Redirects) != 0 || len(r.Scopes) != 0 || len(r.PostLogoutRedirects) != 0 || r.DeviceAuthorization || r.SubjectRegistration != nil {
			return ClientManagementRequest{}, ErrInvalidRequest
		}
		return r, nil
	}
	if r.ClientID != "" || r.Version != 0 {
		return ClientManagementRequest{}, ErrInvalidRequest
	}
	if r.Public && !p.PublicClients {
		return ClientManagementRequest{}, ErrAccessDenied
	}
	if r.DeviceAuthorization && !p.DeviceAuthorization {
		return ClientManagementRequest{}, ErrAccessDenied
	}
	redirects, err := NewRedirectPolicy(r.Redirects)
	if err != nil {
		return ClientManagementRequest{}, ErrInvalidRequest
	}
	for _, target := range redirects.targets {
		if !slices.Contains(p.Redirects, target) {
			return ClientManagementRequest{}, ErrAccessDenied
		}
	}
	if len(r.PostLogoutRedirects) != 0 {
		logout, err := NewRedirectPolicy(r.PostLogoutRedirects)
		if err != nil {
			return ClientManagementRequest{}, ErrInvalidRequest
		}
		for _, target := range logout.targets {
			if !slices.Contains(p.PostLogoutRedirects, target) {
				return ClientManagementRequest{}, ErrAccessDenied
			}
		}
		r.PostLogoutRedirects = slices.Clone(logout.targets)
	}
	scopes, err := validatedScopes(r.Scopes)
	if err != nil || !p.AllowsRegistrationScopes(r.Public, r.DeviceAuthorization, scopes) {
		return ClientManagementRequest{}, ErrInvalidScope
	}
	if !p.AllowsRegistration(r.Public, r.DeviceAuthorization, scopes, r.SubjectRegistration) || !validSubjectRegistration(Client{SubjectRegistration: r.SubjectRegistration, Redirects: redirects.targets}) {
		return ClientManagementRequest{}, ErrAccessDenied
	}
	if r.SubjectRegistration != nil {
		registration := *r.SubjectRegistration
		r.SubjectRegistration = &registration
	}
	r.Redirects = slices.Clone(redirects.targets)
	r.Scopes = scopes
	return r, nil
}

func validateClientManagementBinding(r ClientManagementRequest, p ManagedClientPolicy, issuer Issuer) error {
	if r.Owner != p.Owner || r.TenantID != p.TenantID || r.Origin != issuer.String() || r.CSRF == (session.CSRFToken{}) || !visible(r.Network, 128) || r.RequestKey == (identity.IdempotencyKey{}) {
		return ErrAccessDenied
	}
	if _, err := session.ParseToken(r.Session.Token()); err != nil {
		return ErrInvalidRequest
	}
	return nil
}

func (s *Service) currentClient(ctx context.Context, id string) (Client, error) {
	if s.config.ManagedClients == nil || !strings.HasPrefix(id, ManagedClientPrefix) {
		return s.client(id)
	}
	c, err := s.deps.Clients.CurrentClient(ctx, id)
	if err != nil {
		return Client{}, err
	}
	c, err = ValidateClient(c)
	if err != nil || c.ID != id || c.Owner != s.config.ManagedClients.Owner || c.Resource != s.config.Resource {
		return Client{}, ErrAccessDenied
	}
	if c.Workload != nil {
		if !s.config.ManagedClients.AllowsWorkloadRegistration(c.Public, c.DeviceAuthorization, c.Scopes, c.Workload) {
			return Client{}, ErrAccessDenied
		}
		return c, nil
	}
	if !s.config.ManagedClients.AllowsRegistration(c.Public, c.DeviceAuthorization, c.Scopes, c.SubjectRegistration) {
		return Client{}, ErrAccessDenied
	}
	for _, redirect := range c.Redirects {
		if !slices.Contains(s.config.ManagedClients.Redirects, redirect) {
			return Client{}, ErrAccessDenied
		}
	}
	for _, redirect := range c.PostLogoutRedirects {
		if !slices.Contains(s.config.ManagedClients.PostLogoutRedirects, redirect) {
			return Client{}, ErrAccessDenied
		}
	}
	return c, nil
}
func (s *Service) authenticateClient(ctx context.Context, c Client, a ClientAuthentication) error {
	if s.config.ManagedClients != nil && strings.HasPrefix(c.ID, ManagedClientPrefix) {
		return s.deps.Clients.AuthenticateCurrentClient(ctx, c, a)
	}
	return s.config.AuthenticateClient(ctx, c.ID, a)
}

// ClientSecretDigest is digest-only durable verification for a random 32-byte
// client secret. It is not suitable for human passwords or bearer disclosure.
type ClientSecretDigest [32]byte

func (ClientSecretDigest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("ClientSecretDigest(redacted)"))
}
func (ClientSecretDigest) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (ClientSecretDigest) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// DigestClientSecret binds canonical high-entropy custody to client/secret
// generation. This is not Client.Version after metadata replacement; native
// digest-slot custody owns the generation independently of registration authority.
// Native generation uses independent crypto/rand; no user password is accepted.
func DigestClientSecret(id string, version uint64, wire string) (ClientSecretDigest, error) {
	if !identifier(id) || version == 0 || !opaque32(wire) {
		return ClientSecretDigest{}, ErrInvalidRequest
	}
	h := sha256.New()
	h.Write([]byte("golib-managed-client-secret-v1\x00"))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(id)))
	h.Write(n[:])
	h.Write([]byte(id))
	binary.BigEndian.PutUint64(n[:], version)
	h.Write(n[:])
	h.Write([]byte(wire))
	var d ClientSecretDigest
	copy(d[:], h.Sum(nil))
	return d, nil
}

// VerifySecretDigest authenticates only the exact Basic client/secret-generation digest.
// Digest possession grants no actor, tenant or management authority.
func (a ClientAuthentication) VerifySecretDigest(id string, version uint64, digest ClientSecretDigest) error {
	if a.credential == nil || a.ClientID() != id || digest == (ClientSecretDigest{}) {
		return ErrInvalidClient
	}
	got, err := DigestClientSecret(id, version, a.credential.Password())
	if err != nil || subtle.ConstantTimeCompare(got[:], digest[:]) != 1 {
		return ErrInvalidClient
	}
	return nil
}

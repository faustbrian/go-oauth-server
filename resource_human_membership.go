package oauthserver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// HumanMembershipResourceVerificationConfig explicitly requires one selected
// organization's membership of the authenticated human resource subject. It is
// trusted startup policy, not request input. It does not change ordinary human,
// organization-owned API-key or workload verification. Organization-owned keys
// do not acquire a creator-membership requirement through this profile.
type HumanMembershipResourceVerificationConfig struct {
	Verification   ResourceVerificationConfig
	OrganizationID apikey.OrganizationID
}

// Validated checks finite policy shape without establishing any membership.
func (c HumanMembershipResourceVerificationConfig) Validated() (HumanMembershipResourceVerificationConfig, error) {
	owned, err := c.Verification.Validated()
	if err != nil || !identifier(string(c.OrganizationID)) {
		return HumanMembershipResourceVerificationConfig{}, ErrInvalidRequest
	}
	c.Verification = owned
	return c, nil
}

// HumanMembershipResourceEvidence is trusted native-reader output, not proof
// supplied by a caller or an authentication factory. The membership identity is
// exactly (TenantID, OrganizationID, UserID); UserID must also be the verified
// human access subject. OrganizationVersion is aggregate policy authority;
// OrganizationCredentialVersion is the separate durable ownership revocation
// epoch. MemberVersion and AuthorizationVersion are the actual membership and
// organization-scoped member-policy epochs from the same authoritative read.
// ReadStartedAt, VerifiedAt and ValidUntil retain that read's original times.
// A later access read or cache insertion must never renew this evidence.
type HumanMembershipResourceEvidence struct {
	TenantID                              identity.TenantID
	OrganizationID                        apikey.OrganizationID
	UserID                                identity.UserID
	OrganizationVersion                   uint64
	OrganizationCredentialVersion         uint64
	MemberVersion                         uint64
	AuthorizationVersion                  uint64
	ReadStartedAt, VerifiedAt, ValidUntil time.Time
}

func (HumanMembershipResourceEvidence) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("HumanMembershipResourceEvidence(redacted)"))
}
func (HumanMembershipResourceEvidence) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (HumanMembershipResourceEvidence) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// HumanMembershipResourceAccessProjection composes authenticated human access
// with that same human's current active selected membership. Native readers
// authenticate access kind and repeat current access/owner/client/ancestor and
// membership/policy fences before returning. Membership evidence is independently
// bounded by its original read start, even when it predates the access read.
type HumanMembershipResourceAccessProjection struct {
	Access     ResourceAccessProjection
	Membership HumanMembershipResourceEvidence
}

func (HumanMembershipResourceAccessProjection) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("HumanMembershipResourceAccessProjection(redacted)"))
}
func (HumanMembershipResourceAccessProjection) MarshalJSON() ([]byte, error) {
	return nil, ErrInvalidRequest
}
func (HumanMembershipResourceAccessProjection) MarshalText() ([]byte, error) {
	return nil, ErrInvalidRequest
}

// HumanMembershipResourceAccessReader is a trusted, already policy-bound native
// reader. Borrowed access custody is its only input: callers cannot select an
// organization or impersonate its member. The native owner must obtain actual
// active-member evidence from authenticated authority, never infer it from a
// tenant, token creator, caller-provided identity or organization-owned key.
// Calls are bounded by context, concurrency-safe and return zero on failure.
type HumanMembershipResourceAccessReader interface {
	ReadHumanMembershipResourceAccess(context.Context, string) (HumanMembershipResourceAccessProjection, error)
}

// HumanMembershipResourceVerifier owns only one frozen verification policy and
// optional bounded decision cache. It borrows reader/clock for concurrent calls,
// owns no pool or worker and never refreshes an expired principal in place.
type HumanMembershipResourceVerifier struct {
	config    HumanMembershipResourceVerificationConfig
	reader    HumanMembershipResourceAccessReader
	cache     *resourceDecisionCache[HumanMembershipResourcePrincipal]
	wireLimit int
}

func (*HumanMembershipResourceVerifier) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("HumanMembershipResourceVerifier(redacted)"))
}

// NewHumanMembershipResourceVerifier selects explicit human-member verification.
// Applications normally use its native constructor, not substitute missing
// authority with callbacks. Invalid composition returns ErrInvalidRequest.
func NewHumanMembershipResourceVerifier(c HumanMembershipResourceVerificationConfig, r HumanMembershipResourceAccessReader) (*HumanMembershipResourceVerifier, error) {
	return newHumanMembershipResourceVerifier(c, r, 2048)
}

func newHumanMembershipResourceVerifier(c HumanMembershipResourceVerificationConfig, r HumanMembershipResourceAccessReader, wireLimit int) (*HumanMembershipResourceVerifier, error) {
	owned, err := c.Validated()
	if err != nil || nilDependency(r) {
		return nil, ErrInvalidRequest
	}
	cache, err := newResourceDecisionCache[HumanMembershipResourcePrincipal](owned.Verification.Cache.Capacity)
	if err != nil {
		return nil, err
	}
	return &HumanMembershipResourceVerifier{config: owned, reader: r, cache: cache, wireLimit: wireLimit}, nil
}

// HumanMembershipResourcePrincipal is an opaque scope-bound human-member
// decision. Zero is invalid. Copies preserve all original evidence and its
// earliest absolute deadline. Immediately RequireScope before the resource
// operation; membership metadata alone grants no permission or row ownership.
type HumanMembershipResourcePrincipal struct {
	access     ResourcePrincipal
	membership HumanMembershipResourceEvidence
}

func (HumanMembershipResourcePrincipal) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("HumanMembershipResourcePrincipal(redacted)"))
}
func (HumanMembershipResourcePrincipal) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (HumanMembershipResourcePrincipal) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// Subject returns the authenticated human, never an API-key or workload actor.
func (p HumanMembershipResourcePrincipal) Subject() identity.UserID { return p.access.Subject() }

// TenantID returns the exact configured tenant, not a request selection.
func (p HumanMembershipResourcePrincipal) TenantID() identity.TenantID { return p.access.TenantID() }

// OrganizationID returns the explicitly selected membership's organization.
func (p HumanMembershipResourcePrincipal) OrganizationID() apikey.OrganizationID {
	return p.membership.OrganizationID
}

// Resource returns the exact configured resource origin.
func (p HumanMembershipResourcePrincipal) Resource() string { return p.access.Resource() }

// MembershipEvidence returns copied provenance, not an authorization assertion.
// Its original VerifiedAt and ValidUntil are never replaced with cache times.
func (p HumanMembershipResourcePrincipal) MembershipEvidence() HumanMembershipResourceEvidence {
	return p.membership
}

// ValidUntil returns the earliest applicable absolute evidence/credential expiry.
func (p HumanMembershipResourcePrincipal) ValidUntil() time.Time { return p.access.ValidUntil() }

func (p HumanMembershipResourcePrincipal) evidenceWindow() (time.Time, time.Time) {
	return p.access.evidenceWindow()
}

// RequireScope rechecks the exact scope and combined original evidence deadline.
// It performs no IO, membership inference or authority refresh.
func (p HumanMembershipResourcePrincipal) RequireScope(scope string) error {
	return p.access.RequireScope(scope)
}

// Verify authenticates one human access decision and its exact selected member.
// Missing, foreign or stale evidence fails closed with zero metadata. Positive
// cache reuse requires the complete combined original window to remain valid.
func (v *HumanMembershipResourceVerifier) Verify(ctx context.Context, r ResourceVerifyRequest) (out HumanMembershipResourcePrincipal, err error) {
	defer func() {
		if recover() != nil {
			out, err = HumanMembershipResourcePrincipal{}, ErrUnavailable
		}
	}()
	if v == nil || ctx == nil {
		return out, ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, v.config.Verification.MaximumDuration)
	defer cancel()
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if !visible(r.AccessToken, v.wireLimit) {
		return out, ErrInvalidResourceToken
	}
	if len(r.Scope) > 128 || !v.config.Verification.Scopes.Contains(r.Scope) {
		return out, ErrInvalidScope
	}
	start := v.config.Verification.Clock.Now()
	var key resourceCacheKey
	if v.cache != nil {
		key = v.cache.key(r.AccessToken, r.Scope)
		if cached, ok := v.cache.load(key, start); ok {
			if err := v.cache.checkDecision(ctx, key, cached, start, v.config.Verification.Clock); err != nil {
				return out, err
			}
			return cached, nil
		}
	}
	projection, err := v.reader.ReadHumanMembershipResourceAccess(ctx, r.AccessToken)
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, ErrInvalidResourceToken) {
			return out, ErrInvalidResourceToken
		}
		return out, ErrUnavailable
	}
	now := v.config.Verification.Clock.Now()
	m := projection.Membership
	if m.TenantID != v.config.Verification.TenantID || m.OrganizationID != v.config.OrganizationID || m.UserID != projection.Access.UserID || !identifier(string(m.UserID)) || m.OrganizationVersion == 0 || m.OrganizationCredentialVersion == 0 || m.MemberVersion == 0 || m.AuthorizationVersion == 0 || m.ReadStartedAt.IsZero() || m.VerifiedAt.IsZero() || m.ReadStartedAt.After(m.VerifiedAt) || m.VerifiedAt.After(now) || !m.VerifiedAt.Before(m.ValidUntil) || m.ValidUntil.After(m.ReadStartedAt.Add(20*time.Second)) {
		return out, ErrUnavailable
	}
	if now.Before(start) || !now.Before(m.ValidUntil) {
		return out, ErrInvalidResourceToken
	}
	// Keep ordinary human access validation at its existing owner. This reader
	// contains only the already obtained immutable projection, not another lookup.
	basePolicy := v.config.Verification
	basePolicy.Cache = ResourceCachePolicy{}
	baseVerifier, err := newResourceVerifier(basePolicy, humanMembershipAccessProjectionReader{projection.Access}, v.wireLimit)
	if err != nil {
		return out, err
	}
	access, err := baseVerifier.Verify(ctx, r)
	if err != nil {
		return out, err
	}
	if m.ReadStartedAt.Before(access.start) {
		access.start = m.ReadStartedAt
	}
	if m.ValidUntil.Before(access.until) {
		access.until = m.ValidUntil
	}
	access.subject = identity.UserID(strings.Clone(string(access.subject)))
	access.scope = strings.Clone(access.scope)
	m.UserID = identity.UserID(strings.Clone(string(m.UserID)))
	m.TenantID = identity.TenantID(strings.Clone(string(m.TenantID)))
	m.OrganizationID = apikey.OrganizationID(strings.Clone(string(m.OrganizationID)))
	principal := HumanMembershipResourcePrincipal{access: access, membership: m}
	if v.cache != nil {
		v.cache.store(key, principal)
	}
	if err := principal.RequireScope(r.Scope); err != nil {
		if v.cache != nil {
			v.cache.expire(key, principal)
		}
		return out, err
	}
	if now := v.config.Verification.Clock.Now(); now.Before(start) || !now.Before(principal.ValidUntil()) {
		if v.cache != nil {
			v.cache.expire(key, principal)
		}
		return out, ErrInvalidResourceToken
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return principal, nil
}

type humanMembershipAccessProjectionReader struct{ projection ResourceAccessProjection }

func (r humanMembershipAccessProjectionReader) ReadResourceAccess(context.Context, string) (ResourceAccessProjection, error) {
	return r.projection, nil
}

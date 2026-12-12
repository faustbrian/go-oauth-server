package oauthserver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// WorkloadResourceVerificationConfig is trusted startup policy for exactly one
// configured machine, its calling Basic client, directory and resource. It is
// not customer delegation: no human, organization or caller-selected tenant is
// authenticated. The strict profile has no positive cache or JWT alternative.
// Clock must be fast and concurrency-safe; borrowed reader/clock dependencies
// must outlive concurrent verification. MaximumDuration is 1ms..5s.
type WorkloadResourceVerificationConfig struct {
	Issuer                Issuer
	Environment           string
	TenantID              identity.TenantID
	Owner                 Owner
	WorkloadID            string
	ClientID              string
	ClientVersion         uint64
	Resource              string
	Scopes                ScopeCatalog
	GlobalAuthorityID     string
	PolicyNamespace       string
	ClientPolicyNamespace string
	Clock                 Clock
	MaximumDuration       time.Duration
}

// Validated checks finite policy shape, without establishing native authority.
func (c WorkloadResourceVerificationConfig) Validated() (WorkloadResourceVerificationConfig, error) {
	trustContext := validOrigin(c.Issuer.String()) && identifier(c.Environment) && identifier(string(c.TenantID)) && validOrigin(c.Resource)
	machine := identifier(c.Owner.PlatformID()) && identifier(c.WorkloadID) && identifier(c.ClientID) && c.ClientVersion > 0 && c.ClientVersion != ^uint64(0)
	authority := identifier(c.GlobalAuthorityID) && identifier(c.PolicyNamespace) && identifier(c.ClientPolicyNamespace) && c.PolicyNamespace != c.ClientPolicyNamespace
	bounded := !nilDependency(c.Clock) && c.MaximumDuration >= time.Millisecond && c.MaximumDuration <= 5*time.Second
	if !trustContext || !machine || !authority || !bounded || len(c.Scopes.values) == 0 || hasExtensionScope(c.Scopes.values) {
		return WorkloadResourceVerificationConfig{}, ErrInvalidRequest
	}
	return c, nil
}

// WorkloadResourceLineage is copied native OAuth provenance, never replay
// custody. Depth zero identifies the original client-credentials access token;
// a descendant preserves its actual root and immediate parent metadata revision.
// The native reader must check every current ancestor within the bounded chain.
type WorkloadResourceLineage struct {
	GrantID       string
	GrantVersion  uint64
	RootID        string
	RootVersion   uint64
	ParentID      string
	ParentVersion uint64
	TokenID       string
	Depth         uint8
}

func (l WorkloadResourceLineage) valid() bool {
	if !identifier(l.GrantID) || l.GrantVersion == 0 || !identifier(l.RootID) || !identifier(l.TokenID) || l.RootVersion != 1 || l.Depth > 4 {
		return false
	}
	if l.Depth == 0 {
		return l.TokenID == l.RootID && l.ParentID == "" && l.ParentVersion == 0
	}
	if !identifier(l.ParentID) || l.ParentVersion != 1 || l.RootID == l.TokenID || l.ParentID == l.TokenID {
		return false
	}
	return (l.Depth == 1) == (l.ParentID == l.RootID)
}

// WorkloadResourceAccessProjection is trusted native-reader output, not a
// credential or a public authentication factory. The non-human workload owner
// and the calling client remain distinct. Its directory/workload/client epochs
// must match current native owners; Lineage must retain live exact ancestors.
// ReadStartedAt precedes every contributing read and cannot be renewed by a
// later fence. ValidUntil cannot exceed that original start+20s or token expiry.
type WorkloadResourceAccessProjection struct {
	Issuer                                                     Issuer
	Environment                                                string
	TenantID                                                   identity.TenantID
	Owner                                                      Owner
	WorkloadID                                                 string
	ClientID                                                   string
	ClientVersion                                              uint64
	Resource                                                   string
	Scopes                                                     []string
	Kind                                                       TokenKind
	GlobalAuthorityID, PolicyNamespace, ClientPolicyNamespace  string
	GlobalVersion, TenantVersion, WorkloadAuthorizationVersion uint64
	ClientAuthorizationVersion                                 uint64
	Lineage                                                    WorkloadResourceLineage
	ReadStartedAt, ValidUntil, TokenExpiresAt                  time.Time
}

func (WorkloadResourceAccessProjection) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("WorkloadResourceAccessProjection(redacted)"))
}
func (WorkloadResourceAccessProjection) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (WorkloadResourceAccessProjection) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// WorkloadResourceAccessReader is already bound to trusted native policy.
// Borrowed opaque access custody is its only request input. Implementations
// must authenticate token kind and current directory, workload, calling client
// and every ancestor, repeating primary fences before return. No positive cache,
// introspection Active, fabricated UserID, write or refresh fallback is allowed.
type WorkloadResourceAccessReader interface {
	ReadWorkloadResourceAccess(context.Context, string) (WorkloadResourceAccessProjection, error)
}

// WorkloadResourceVerifier owns immutable machine policy, with no background
// work or pool ownership. NewWorkloadResourceVerifier is strict; only the
// explicit cached constructor permits bounded process-local positive reuse.
type WorkloadResourceVerifier struct {
	config WorkloadResourceVerificationConfig
	reader WorkloadResourceAccessReader
	cache  *resourceDecisionCache[WorkloadResourcePrincipal]
}

func (*WorkloadResourceVerifier) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("WorkloadResourceVerifier(redacted)"))
}

// NewWorkloadResourceVerifier freezes one trusted reader and exact policy.
// Applications normally compose the native constructor rather than supplying
// missing authority as callbacks. Invalid composition returns ErrInvalidRequest.
func NewWorkloadResourceVerifier(c WorkloadResourceVerificationConfig, r WorkloadResourceAccessReader) (*WorkloadResourceVerifier, error) {
	return newWorkloadResourceVerifier(c, r, ResourceCachePolicy{})
}

// NewCachedWorkloadResourceVerifier explicitly selects positive decision reuse
// for one exact token/scope under the same frozen machine policy. Capacity must
// be positive; policy uses ResourceCachePolicy's existing bounded store and
// deployment reserve. Authority never lasts beyond the earliest original
// read-start+20s or token expiry. MaximumDuration, ClockUncertainty and
// DecisionRaceBudget must fit the separate 10s reserve, keeping the total
// withdrawal bound at most 30s. Twenty seconds is an upper bound, not a TTL
// guaranteed to every read. No raw tokens, shared cache or refresh worker are
// retained. The strict constructor and its config remain unchanged.
func NewCachedWorkloadResourceVerifier(c WorkloadResourceVerificationConfig, r WorkloadResourceAccessReader, policy ResourceCachePolicy) (*WorkloadResourceVerifier, error) {
	if policy.Capacity <= 0 {
		return nil, ErrInvalidRequest
	}
	return newWorkloadResourceVerifier(c, r, policy)
}

func newWorkloadResourceVerifier(c WorkloadResourceVerificationConfig, r WorkloadResourceAccessReader, policy ResourceCachePolicy) (*WorkloadResourceVerifier, error) {
	owned, err := c.Validated()
	if err != nil || nilDependency(r) || !policy.valid(owned.MaximumDuration) {
		return nil, ErrInvalidRequest
	}
	cache, err := newResourceDecisionCache[WorkloadResourcePrincipal](policy.Capacity)
	if err != nil {
		return nil, err
	}
	return &WorkloadResourceVerifier{config: owned, reader: r, cache: cache}, nil
}

// WorkloadResourcePrincipal is a scope-bound non-human machine decision, not a
// customer, human actor or organization delegation. Zero is invalid. Metadata
// getters confer no authority: RequireScope immediately before the configured
// machine operation and apply application business/row-owner policy separately.
// Copies retain the original clock and deadline, never renewable token custody.
type WorkloadResourcePrincipal struct {
	owner           Owner
	workload        string
	tenant          identity.TenantID
	client          string
	clientVersion   uint64
	resource, scope string
	lineage         WorkloadResourceLineage
	start, until    time.Time
	clock           Clock
}

func (WorkloadResourcePrincipal) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("WorkloadResourcePrincipal(redacted)"))
}
func (WorkloadResourcePrincipal) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (WorkloadResourcePrincipal) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// Owner returns the configured platform, not a human or customer owner.
func (p WorkloadResourcePrincipal) Owner() Owner { return p.owner }

// WorkloadID returns the actual non-human service-account identity.
func (p WorkloadResourcePrincipal) WorkloadID() string { return p.workload }

// TenantID returns the fixed machine isolation binding, not customer authority.
func (p WorkloadResourcePrincipal) TenantID() identity.TenantID { return p.tenant }

// ClientID returns the separately authenticated calling Basic registration.
func (p WorkloadResourcePrincipal) ClientID() string { return p.client }

// ClientVersion returns that exact immutable registration epoch.
func (p WorkloadResourcePrincipal) ClientVersion() uint64 { return p.clientVersion }

// Resource returns the exact configured resource origin.
func (p WorkloadResourcePrincipal) Resource() string { return p.resource }

// Lineage returns copied original root and parent provenance, not replay power.
func (p WorkloadResourcePrincipal) Lineage() WorkloadResourceLineage { return p.lineage }

// ReadStartedAt returns the earliest original evidence read start.
func (p WorkloadResourcePrincipal) ReadStartedAt() time.Time { return p.start }

// ValidUntil returns the original absolute deadline, without renewing it.
func (p WorkloadResourcePrincipal) ValidUntil() time.Time { return p.until }

func (p WorkloadResourcePrincipal) evidenceWindow() (time.Time, time.Time) {
	return p.start, p.until
}

// RequireScope checks only the exact verified machine scope and original clock
// window. It does not refresh native evidence or grant customer authorization.
func (p WorkloadResourcePrincipal) RequireScope(scope string) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrUnavailable
		}
	}()
	if nilDependency(p.clock) || p.workload == "" || scope != p.scope {
		return ErrInvalidResourceToken
	}
	now := p.clock.Now()
	if now.Before(p.start) || !now.Before(p.until) {
		return ErrInvalidResourceToken
	}
	return nil
}

// Verify returns one scope-bound machine principal, or zero with an error.
// Strict calls perform a fresh bounded native read. Explicitly cached calls
// reuse only the exact still-valid token/scope decision. Failure or cancellation
// never renews evidence or returns partial metadata.
func (v *WorkloadResourceVerifier) Verify(ctx context.Context, r ResourceVerifyRequest) (out WorkloadResourcePrincipal, err error) {
	defer func() {
		if recover() != nil {
			out, err = WorkloadResourcePrincipal{}, ErrUnavailable
		}
	}()
	if v == nil || ctx == nil {
		return out, ErrInvalidRequest
	}
	ctx, stop := context.WithTimeout(ctx, v.config.MaximumDuration)
	defer stop()
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if !visible(r.AccessToken, 2048) {
		return out, ErrInvalidResourceToken
	}
	if len(r.Scope) > 128 || !v.config.Scopes.Contains(r.Scope) {
		return out, ErrInvalidScope
	}
	start := v.config.Clock.Now()
	var key resourceCacheKey
	if v.cache != nil {
		key = v.cache.key(r.AccessToken, r.Scope)
		if cached, ok := v.cache.load(key, start); ok {
			if err := v.cache.checkDecision(ctx, key, cached, start, v.config.Clock); err != nil {
				return out, err
			}
			return cached, nil
		}
	}
	p, err := v.reader.ReadWorkloadResourceAccess(ctx, r.AccessToken)
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, ErrInvalidResourceToken) {
			return out, ErrInvalidResourceToken
		}
		return out, ErrUnavailable
	}
	now := v.config.Clock.Now()
	c := v.config
	trustContext := p.Issuer == c.Issuer && p.Environment == c.Environment && p.TenantID == c.TenantID && p.Resource == c.Resource
	machine := p.Owner == c.Owner && p.WorkloadID == c.WorkloadID && p.ClientID == c.ClientID && p.ClientVersion == c.ClientVersion && p.Kind == TokenAccess
	authority := p.GlobalAuthorityID == c.GlobalAuthorityID && p.PolicyNamespace == c.PolicyNamespace && p.ClientPolicyNamespace == c.ClientPolicyNamespace && p.GlobalVersion > 0 && p.TenantVersion > 0 && p.WorkloadAuthorizationVersion > 0 && p.ClientAuthorizationVersion == c.ClientVersion
	window := !p.ReadStartedAt.IsZero() && !p.ReadStartedAt.After(now) && !now.Before(start) && p.ValidUntil.After(p.ReadStartedAt) && !p.ValidUntil.After(p.ReadStartedAt.Add(20*time.Second)) && !p.TokenExpiresAt.IsZero() && p.TokenExpiresAt.Year() <= 9999
	scopes, scopeErr := validatedScopes(p.Scopes)
	if !trustContext || !machine || !authority || !window || !p.Lineage.valid() || scopeErr != nil || !slices.Equal(scopes, p.Scopes) {
		return out, ErrUnavailable
	}
	until := p.ValidUntil
	for _, deadline := range []time.Time{start.Add(20 * time.Second), p.TokenExpiresAt} {
		if deadline.Before(until) {
			until = deadline
		}
	}
	if !now.Before(until) {
		return out, ErrInvalidResourceToken
	}
	if !slices.Contains(scopes, r.Scope) {
		return out, ErrInvalidScope
	}
	lineage := p.Lineage
	lineage.GrantID, lineage.RootID = strings.Clone(lineage.GrantID), strings.Clone(lineage.RootID)
	lineage.ParentID, lineage.TokenID = strings.Clone(lineage.ParentID), strings.Clone(lineage.TokenID)
	principal := WorkloadResourcePrincipal{owner: c.Owner, workload: c.WorkloadID, tenant: c.TenantID, client: c.ClientID, clientVersion: c.ClientVersion, resource: c.Resource, scope: strings.Clone(r.Scope), lineage: lineage, start: p.ReadStartedAt, until: until, clock: c.Clock}
	if v.cache != nil {
		v.cache.store(key, principal)
		if err := v.cache.checkDecision(ctx, key, principal, start, v.config.Clock); err != nil {
			return out, err
		}
	}
	if ctx.Err() != nil {
		return WorkloadResourcePrincipal{}, ctx.Err()
	}
	return principal, nil
}

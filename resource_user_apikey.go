package oauthserver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// UserAPIKeyResourceLineage is immutable provenance, not replay authority.
// RootID belongs to API keys; access parents and TokenID belong to OAuth.
// Native readers must check the full bounded chain and current withdrawal.
type UserAPIKeyResourceLineage struct {
	RootID          apikey.KeyID
	RootVersion     uint64
	ParentID        string
	ParentTokenType string
	ParentVersion   uint64
	TokenID         string
	Depth           uint8
}

func (l UserAPIKeyResourceLineage) valid(actor apikey.KeyID) bool {
	if _, err := apikey.ParseKeyID(string(actor)); err != nil {
		return false
	}
	if l.RootID != actor || l.RootVersion == 0 || !identifier(l.TokenID) || !identifier(l.ParentID) || l.Depth == 0 || l.Depth > 4 {
		return false
	}
	if l.Depth == 1 {
		return l.ParentTokenType == APIKeyTokenType && l.ParentID == string(l.RootID) && l.ParentVersion == l.RootVersion
	}
	return l.ParentTokenType == AccessTokenType && l.ParentID != l.TokenID && l.ParentVersion == 1
}

// UserAPIKeyResourceAccessProjection is trusted native-reader output for one
// opaque USER-key access token, never a session or bearer assertion.
// Owner, APIKeyActor and ClientID identify different authorities. ReadStartedAt
// precedes all contributing reads; ValidUntil retains their earliest original
// deadline, at most twenty seconds and bounded by token/key expiry. Absent
// CredentialExpiresAt is accepted only by the explicit trusted legacy profile.
type UserAPIKeyResourceAccessProjection struct {
	Issuer                                                         Issuer
	Environment                                                    string
	Owner                                                          apikey.Owner
	APIKeyActor                                                    apikey.KeyID
	TenantID                                                       identity.TenantID
	ClientID                                                       string
	ClientVersion                                                  uint64
	Resource                                                       string
	Scopes                                                         []string
	Kind                                                           TokenKind
	Lineage                                                        UserAPIKeyResourceLineage
	ReadStartedAt, ValidUntil, TokenExpiresAt, CredentialExpiresAt time.Time
}

func (UserAPIKeyResourceAccessProjection) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("UserAPIKeyResourceAccessProjection(redacted)"))
}
func (UserAPIKeyResourceAccessProjection) MarshalJSON() ([]byte, error) {
	return nil, ErrInvalidRequest
}
func (UserAPIKeyResourceAccessProjection) MarshalText() ([]byte, error) {
	return nil, ErrInvalidRequest
}

// UserAPIKeyResourceAccessReader is a trusted, already policy-bound native
// reader. The only input is borrowed access custody; tenant/client/resource
// selection and current key, USER owner and parent authority are server-owned.
// Neither session authority nor RFC7662 Active can substitute for that proof.
type UserAPIKeyResourceAccessReader interface {
	ReadUserAPIKeyResourceAccess(context.Context, string) (UserAPIKeyResourceAccessProjection, error)
}

// UserAPIKeyResourceVerifier selects opaque USER-key delegation. The default
// constructor requires modern source expiry; legacy selection is separate.
// Immutable policy, reader and clock are borrowed for concurrent bounded calls.
// It owns no pool or worker. Cache zero means fresh native reads; explicit
// reuse keeps exact token/scope decisions only until their original cutoff.
type UserAPIKeyResourceVerifier struct {
	config              ResourceVerificationConfig
	reader              UserAPIKeyResourceAccessReader
	cache               *resourceDecisionCache[UserAPIKeyResourcePrincipal]
	allowLegacyNoExpiry bool
}

func (*UserAPIKeyResourceVerifier) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("UserAPIKeyResourceVerifier(redacted)"))
}

// NewUserAPIKeyResourceVerifier freezes exact tenant/client/resource policy and
// a trusted reader. Applications normally select the native constructor, not
// supply missing authority themselves. Invalid composition is ErrInvalidRequest.
func NewUserAPIKeyResourceVerifier(c ResourceVerificationConfig, r UserAPIKeyResourceAccessReader) (*UserAPIKeyResourceVerifier, error) {
	owned, err := c.Validated()
	if err != nil || nilDependency(r) {
		return nil, ErrInvalidRequest
	}
	cache, err := newResourceDecisionCache[UserAPIKeyResourcePrincipal](owned.Cache.Capacity)
	if err != nil {
		return nil, err
	}
	return &UserAPIKeyResourceVerifier{config: owned, reader: r, cache: cache}, nil
}

// NewLegacyUserAPIKeyResourceVerifier separately selects a trusted native
// verify-only legacy USER-key reader. Unlike the modern default, an originally
// absent credential expiry stays absent; finite token expiry and the earliest
// original twenty-second evidence cutoff remain mandatory. The reader must
// establish the actual selected legacy configuration, not infer it from token
// text or missing expiry. Applications normally use the native constructor.
// Borrowed ownership, concurrency and errors match NewUserAPIKeyResourceVerifier.
func NewLegacyUserAPIKeyResourceVerifier(c ResourceVerificationConfig, r UserAPIKeyResourceAccessReader) (*UserAPIKeyResourceVerifier, error) {
	v, err := NewUserAPIKeyResourceVerifier(c, r)
	if err != nil {
		return nil, err
	}
	v.allowLegacyNoExpiry = true
	return v, nil
}

// UserAPIKeyResourcePrincipal is an opaque result of completed key-derived
// resource verification, not human authentication or session custody. Zero is
// invalid. Metadata grants no authority: immediately RequireScope before the
// selected operation, then apply application-specific business/row policy.
// Copies retain the exact scope, trusted clock and original absolute cutoff.
type UserAPIKeyResourcePrincipal struct {
	owner           apikey.Owner
	actor           apikey.KeyID
	tenant          identity.TenantID
	client          string
	clientVersion   uint64
	resource, scope string
	lineage         UserAPIKeyResourceLineage
	start, until    time.Time
	clock           Clock
}

func (UserAPIKeyResourcePrincipal) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("UserAPIKeyResourcePrincipal(redacted)"))
}
func (UserAPIKeyResourcePrincipal) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (UserAPIKeyResourcePrincipal) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// Owner returns the tagged canonical USER owner, not an authenticated human.
func (p UserAPIKeyResourcePrincipal) Owner() apikey.Owner { return p.owner }

// APIKeyActor returns the authenticated integration key, not its owner/client.
func (p UserAPIKeyResourcePrincipal) APIKeyActor() apikey.KeyID { return p.actor }

// TenantID returns the immutable verified tenant.
func (p UserAPIKeyResourcePrincipal) TenantID() identity.TenantID { return p.tenant }

// ClientID returns the separately authenticated calling Basic registration.
func (p UserAPIKeyResourcePrincipal) ClientID() string { return p.client }

// ClientVersion returns the exact calling registration epoch.
func (p UserAPIKeyResourcePrincipal) ClientVersion() uint64 { return p.clientVersion }

// Resource returns the exact configured audience origin.
func (p UserAPIKeyResourcePrincipal) Resource() string { return p.resource }

// Lineage returns nonsecret root/parent provenance, never replay authority.
func (p UserAPIKeyResourcePrincipal) Lineage() UserAPIKeyResourceLineage { return p.lineage }

// ReadStartedAt returns the earliest original contributing read start.
func (p UserAPIKeyResourcePrincipal) ReadStartedAt() time.Time { return p.start }

// ValidUntil returns the earliest original deadline without refreshing it.
func (p UserAPIKeyResourcePrincipal) ValidUntil() time.Time { return p.until }

func (p UserAPIKeyResourcePrincipal) evidenceWindow() (time.Time, time.Time) { return p.start, p.until }

func (p UserAPIKeyResourcePrincipal) detached() (UserAPIKeyResourcePrincipal, error) {
	owner := p.owner.Spec()
	p.tenant = identity.TenantID(strings.Clone(string(p.tenant)))
	owner.TenantID = p.tenant
	owner.UserID = identity.UserID(strings.Clone(string(owner.UserID)))
	var err error
	p.owner, err = apikey.NewOwner(owner)
	if err != nil {
		return UserAPIKeyResourcePrincipal{}, ErrUnavailable
	}
	p.actor = apikey.KeyID(strings.Clone(string(p.actor)))
	p.client = strings.Clone(p.client)
	p.resource = strings.Clone(p.resource)
	p.scope = strings.Clone(p.scope)
	p.lineage.RootID = p.actor
	p.lineage.ParentID = strings.Clone(p.lineage.ParentID)
	p.lineage.ParentTokenType = strings.Clone(p.lineage.ParentTokenType)
	p.lineage.TokenID = strings.Clone(p.lineage.TokenID)
	return p, nil
}

// RequireScope checks the exact verified scope and original clock window. It
// performs no refresh and decides no application-specific business policy.
func (p UserAPIKeyResourcePrincipal) RequireScope(scope string) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrUnavailable
		}
	}()
	if nilDependency(p.clock) || p.owner.Spec().Kind != apikey.OwnerUser || p.actor == "" || scope != p.scope {
		return ErrInvalidResourceToken
	}
	now := p.clock.Now()
	if now.Before(p.start) || !now.Before(p.until) {
		return ErrInvalidResourceToken
	}
	return nil
}

// Verify returns one scope-bound USER-key principal or a zero result/error.
// Strict calls always read native authority. Explicit cache hits preserve the
// original decision; stale/missing evidence requires a bounded fresh read, with
// no stale fallback or metadata disclosure on failure/cancellation.
func (v *UserAPIKeyResourceVerifier) Verify(ctx context.Context, r ResourceVerifyRequest) (out UserAPIKeyResourcePrincipal, err error) {
	defer func() {
		if recover() != nil {
			out, err = UserAPIKeyResourcePrincipal{}, ErrUnavailable
		}
	}()
	if v == nil || ctx == nil {
		return out, ErrInvalidRequest
	}
	c := v.config
	ctx, stop := context.WithTimeout(ctx, c.MaximumDuration)
	defer stop()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if !visible(r.AccessToken, 2048) {
		return out, ErrInvalidResourceToken
	}
	if len(r.Scope) > 128 || !c.Scopes.Contains(r.Scope) {
		return out, ErrInvalidScope
	}
	start := c.Clock.Now()
	var key resourceCacheKey
	if v.cache != nil {
		key = v.cache.key(r.AccessToken, r.Scope)
		if cached, ok := v.cache.load(key, start); ok {
			if err := v.cache.checkDecision(ctx, key, cached, start, c.Clock); err != nil {
				return out, err
			}
			return cached, nil
		}
	}
	p, err := v.reader.ReadUserAPIKeyResourceAccess(ctx, r.AccessToken)
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, ErrInvalidResourceToken) {
			return out, ErrInvalidResourceToken
		}
		return out, ErrUnavailable
	}
	now := c.Clock.Now()
	owner := p.Owner.Spec()
	scopes, err := validatedScopes(p.Scopes)
	ownerMatches := p.Owner.Validate() == nil && owner.Kind == apikey.OwnerUser && owner.TenantID == c.TenantID
	contextMatches := p.Issuer == c.Issuer && p.Environment == c.Environment && p.TenantID == c.TenantID && p.ClientID == c.ClientID && p.ClientVersion == c.ClientVersion && p.Resource == c.Resource
	windowValid := !p.ReadStartedAt.IsZero() && !p.ReadStartedAt.After(now) && !now.Before(start) && p.ValidUntil.After(p.ReadStartedAt) && !p.ValidUntil.After(p.ReadStartedAt.Add(20*time.Second))
	credentialExpiryValid := !p.CredentialExpiresAt.IsZero() || v.allowLegacyNoExpiry
	if err != nil || !slices.Equal(scopes, p.Scopes) || p.Kind != TokenAccess || !ownerMatches || !contextMatches || !p.Lineage.valid(p.APIKeyActor) || !windowValid || p.TokenExpiresAt.IsZero() || p.TokenExpiresAt.Year() > 9999 || !credentialExpiryValid || p.CredentialExpiresAt.Year() > 9999 {
		return out, ErrUnavailable
	}
	until := p.ValidUntil
	for _, deadline := range []time.Time{start.Add(20 * time.Second), p.TokenExpiresAt, p.CredentialExpiresAt} {
		// shared-issuer-v1 preserves absent imported legacy expiry without
		// replacing the finite OAuth/evidence deadlines with invented metadata.
		if !deadline.IsZero() && deadline.Before(until) {
			until = deadline
		}
	}
	if !now.Before(until) {
		return out, ErrInvalidResourceToken
	}
	if !slices.Contains(scopes, r.Scope) {
		return out, ErrInvalidScope
	}
	principal := UserAPIKeyResourcePrincipal{owner: p.Owner, actor: p.APIKeyActor, tenant: p.TenantID, client: p.ClientID, clientVersion: p.ClientVersion, resource: p.Resource, scope: r.Scope, lineage: p.Lineage, start: p.ReadStartedAt, until: until, clock: c.Clock}
	if v.cache != nil {
		principal, err = principal.detached()
		if err != nil {
			return out, err
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		v.cache.store(key, principal)
		if err := v.cache.checkDecision(ctx, key, principal, start, c.Clock); err != nil {
			return out, err
		}
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	return principal, nil
}

package oauthpostgres

import (
	"context"
	"slices"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// NewWorkloadResourceVerifier composes strict opaque-access verification for one
// configured Basic workload and the existing native restricted-exchange profile.
// policy fixes its machine tenant, platform, workload, caller, directory and
// audience; it never grants customer/human delegation. Managed clients, human
// tokens, JWTs, positive caches and RFC7662 Active approximations are excluded.
// Install/select the existing workload and exchange histories and initialize
// their actual authority owners first; construction creates no state or schema.
// Borrowed pool, keys and clocks must outlive concurrent bounded Verify calls.
func NewWorkloadResourceVerifier(pool *database.Pool, c Config, keys *keyring.Provider, policy oauth.WorkloadResourceVerificationConfig) (*oauth.WorkloadResourceVerifier, error) {
	return newWorkloadResourceVerifier(pool, c, keys, policy, oauth.ResourceCachePolicy{})
}

// NewCachedWorkloadResourceVerifier explicitly selects the root verifier's
// bounded process-local positive reuse over the same strict native machine
// reader. cache must have positive capacity and the deployment uncertainty,
// decision race and policy.MaximumDuration must fit its existing 10s reserve.
// A hit reuses only the exact token/scope under this frozen composition; it
// performs no primary lookup. The cutoff remains the earliest original
// read-start+20s or token expiry, never cache insertion or hit time. Withdrawal
// and outages become visible on expiry; refresh fails closed without stale
// authorization. No default, tenant, caller, directory or lineage rule changes.
func NewCachedWorkloadResourceVerifier(pool *database.Pool, c Config, keys *keyring.Provider, policy oauth.WorkloadResourceVerificationConfig, cache oauth.ResourceCachePolicy) (*oauth.WorkloadResourceVerifier, error) {
	if cache.Capacity <= 0 {
		return nil, oauth.ErrInvalidRequest
	}
	return newWorkloadResourceVerifier(pool, c, keys, policy, cache)
}

func newWorkloadResourceVerifier(pool *database.Pool, c Config, keys *keyring.Provider, policy oauth.WorkloadResourceVerificationConfig, cache oauth.ResourceCachePolicy) (*oauth.WorkloadResourceVerifier, error) {
	policy, err := policy.Validated()
	if err != nil || c.Protocol.WorkloadExchange == nil {
		return nil, oauth.ErrInvalidRequest
	}
	s, err := NewStore(pool, c, keys)
	if err != nil {
		return nil, err
	}
	var client oauth.Client
	for _, candidate := range s.config.Protocol.Clients {
		if candidate.ID == policy.ClientID {
			client = candidate
			break
		}
	}
	configuredMachine := client.ID != "" && !s.managedID(policy.ClientID) && client.Workload != nil && !client.Public && client.AuthenticationMethod == "client_secret_basic"
	if !configuredMachine {
		return nil, oauth.ErrInvalidRequest
	}
	machine := client.Owner == policy.Owner && client.Workload.ID() == policy.WorkloadID && client.Workload.TenantID() == policy.TenantID && client.Version == policy.ClientVersion
	trustContext := policy.Issuer == s.config.Protocol.Issuer && policy.Environment == s.config.Protocol.Environment && policy.Resource == client.Resource && scopeSubset(policy.Scopes.Scopes(), client.Scopes)
	directory := policy.GlobalAuthorityID == s.config.WorkloadAuthority.GlobalAuthorityID && policy.PolicyNamespace == s.config.WorkloadAuthority.PolicyNamespace && policy.ClientPolicyNamespace == s.config.WorkloadExchangeClientNamespace
	if !machine || !trustContext || !directory {
		return nil, oauth.ErrInvalidRequest
	}
	reader := &workloadResourceReader{store: s, policy: policy, client: client}
	if cache == (oauth.ResourceCachePolicy{}) {
		return oauth.NewWorkloadResourceVerifier(policy, reader)
	}
	return oauth.NewCachedWorkloadResourceVerifier(policy, reader, cache)
}

type workloadResourceReader struct {
	store  *Store
	policy oauth.WorkloadResourceVerificationConfig
	client oauth.Client
}

func (r *workloadResourceReader) ReadWorkloadResourceAccess(ctx context.Context, token string) (out oauth.WorkloadResourceAccessProjection, err error) {
	defer func() {
		if recover() != nil {
			out, err = oauth.WorkloadResourceAccessProjection{}, oauth.ErrUnavailable
		}
	}()
	ctx, stop, err := r.store.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	s := r.store
	start := s.now()
	// lookup authenticates the exact opaque access digest namespace and native
	// immutable registration fingerprint; no request chooses a client or tenant.
	a, err := s.lookup(ctx, token, r.client, []oauth.TokenKind{oauth.TokenAccess})
	if err != nil {
		return out, resourceAccessError(ctx, err)
	}
	now, err := s.introspectionTime(ctx)
	if err != nil {
		return out, err
	}
	if !r.active(a, now) {
		return out, oauth.ErrInvalidResourceToken
	}
	scopes, err := selectedScopes(a.Payload.Scopes)
	if err != nil || !slices.Equal(scopes, a.Payload.Scopes) || !scopeSubset(scopes, r.client.Scopes) {
		return out, oauth.ErrInvalidResourceToken
	}
	if err := r.currentAuthority(ctx, a, now); err != nil {
		return out, resourceAccessError(ctx, err)
	}
	current, err := s.lookup(ctx, token, r.client, []oauth.TokenKind{oauth.TokenAccess})
	if err != nil {
		return out, resourceAccessError(ctx, err)
	}
	now, err = s.introspectionTime(ctx)
	if err != nil {
		return out, err
	}
	if !r.active(current, now) || !sameJSON(current, a) {
		return out, oauth.ErrInvalidResourceToken
	}
	// Repeat the original native directory/workload/client and bounded ancestor
	// checks after late OAuth work. Neither pass renews the earliest read start.
	if err := r.currentAuthority(ctx, a, now); err != nil {
		return out, resourceAccessError(ctx, err)
	}
	current, err = s.lookup(ctx, token, r.client, []oauth.TokenKind{oauth.TokenAccess})
	if err != nil {
		return out, resourceAccessError(ctx, err)
	}
	now, err = s.introspectionTime(ctx)
	if err != nil {
		return out, err
	}
	finished := s.now()
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if finished.Before(start) || !finished.Before(start.Add(20*time.Second)) {
		return out, oauth.ErrUnavailable
	}
	if !r.active(current, now) || !sameJSON(current, a) {
		return out, oauth.ErrInvalidResourceToken
	}
	until := resourceExpiry(start.Add(20*time.Second), a.ExpiresAt, a.Grant.ExpiresAt)
	if !now.Before(until) || !finished.Before(until) {
		return out, oauth.ErrInvalidResourceToken
	}
	w := a.Grant.Workload
	return oauth.WorkloadResourceAccessProjection{Issuer: s.config.Protocol.Issuer, Environment: s.config.Protocol.Environment, TenantID: a.Grant.Tenant, Owner: r.client.Owner, WorkloadID: w.ID, ClientID: a.Grant.ClientID, ClientVersion: a.Grant.ClientVersion, Resource: a.Grant.Resource, Scopes: slices.Clone(scopes), Kind: a.Kind, GlobalAuthorityID: w.GlobalAuthorityID, PolicyNamespace: w.PolicyNamespace, ClientPolicyNamespace: w.ClientPolicyNamespace, GlobalVersion: w.GlobalVersion, TenantVersion: w.TenantVersion, WorkloadAuthorizationVersion: w.AuthorizationVersion, ClientAuthorizationVersion: w.ClientAuthorizationVersion, Lineage: workloadResourceLineage(a), ReadStartedAt: start, ValidUntil: until, TokenExpiresAt: resourceExpiry(a.ExpiresAt, a.Grant.ExpiresAt)}, nil
}

func (r *workloadResourceReader) active(a artifactRecord, now time.Time) bool {
	g := a.Grant
	return a.Kind == oauth.TokenAccess && g.Workload != nil && g.User == "" && g.APIKeySource == nil && g.Tenant == r.policy.TenantID && g.ClientID == r.policy.ClientID && g.ClientVersion == r.policy.ClientVersion && g.Resource == r.policy.Resource && activeIntrospectionArtifact(a, now)
}

func (r *workloadResourceReader) currentAuthority(ctx context.Context, a artifactRecord, now time.Time) error {
	if _, err := r.store.workloadIntrospectionAuthority(ctx, a.Grant, r.client); err != nil {
		return err
	}
	return r.store.readExchangeLineage(ctx, a, now)
}

func workloadResourceLineage(a artifactRecord) oauth.WorkloadResourceLineage {
	lineage := oauth.WorkloadResourceLineage{GrantID: a.Grant.ID, GrantVersion: a.Grant.Version, RootID: a.ID, RootVersion: a.MetadataVersion, TokenID: a.ID}
	if e := a.Payload.Exchange; e != nil {
		lineage.RootID, lineage.RootVersion = e.RootID, e.RootVersion
		lineage.ParentID, lineage.ParentVersion = e.ParentID, e.ParentVersion
		lineage.Depth = e.Depth
	}
	return lineage
}

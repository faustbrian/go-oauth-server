package oauthpostgres

import (
	"context"
	"slices"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// NewUserAPIKeyResourceVerifier selects actual opaque access derived from the
// configured modern native USER-key source. Install/select APIKeyExchange and
// bootstrap its exact Basic client first. Legacy, session, organization and JWT
// authority are not accepted. Borrowed pool, keys, source and clocks must outlive
// concurrent calls. policy.Cache opts into bounded process-local reuse; zero
// performs strict native reads. No worker, migration or authority is installed.
func NewUserAPIKeyResourceVerifier(pool *database.Pool, c Config, keys *keyring.Provider, policy oauth.ResourceVerificationConfig) (*oauth.UserAPIKeyResourceVerifier, error) {
	if c.Protocol.APIKeyExchange == nil || c.Protocol.APIKeyExchange.LegacySHA256 {
		return nil, oauth.ErrInvalidRequest
	}
	return newUserAPIKeyResourceVerifier(pool, c, keys, policy)
}

// NewLegacyUserAPIKeyResourceVerifier separately selects actual opaque access
// derived from the explicitly configured verify-only legacy USER-key source.
// Root APIKeyExchangePolicy.LegacySHA256 and the native source must agree;
// neither request text nor absent expiry selects or falls back to this profile.
// Original absent credential expiry is preserved only when its source permits
// it. Finite OAuth expiry, current root/parent/USER/client checks and the earliest
// original twenty-second evidence cutoff remain mandatory, including cache hits.
// Borrowed ownership, bootstrap obligations and errors match the modern native
// constructor. No issuance, schema, session, organization or JWT profile is added.
func NewLegacyUserAPIKeyResourceVerifier(pool *database.Pool, c Config, keys *keyring.Provider, policy oauth.ResourceVerificationConfig) (*oauth.UserAPIKeyResourceVerifier, error) {
	if c.Protocol.APIKeyExchange == nil || !c.Protocol.APIKeyExchange.LegacySHA256 {
		return nil, oauth.ErrInvalidRequest
	}
	return newUserAPIKeyResourceVerifier(pool, c, keys, policy)
}

func newUserAPIKeyResourceVerifier(pool *database.Pool, c Config, keys *keyring.Provider, policy oauth.ResourceVerificationConfig) (*oauth.UserAPIKeyResourceVerifier, error) {
	policy, err := policy.Validated()
	if err != nil || c.APIKeyExchange == nil {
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
	if !s.apiKeyExchangeSelected(client) || policy.TenantID != s.config.APIKeyExchange.TenantID || client.Version != policy.ClientVersion || policy.Issuer != s.config.Protocol.Issuer || policy.Environment != s.config.Protocol.Environment || policy.Resource != client.Resource || !scopeSubset(policy.Scopes.Scopes(), client.Scopes) {
		return nil, oauth.ErrInvalidRequest
	}
	reader := &userAPIKeyResourceReader{store: s, policy: policy, client: client}
	if s.config.Protocol.APIKeyExchange.LegacySHA256 {
		return oauth.NewLegacyUserAPIKeyResourceVerifier(policy, reader)
	}
	return oauth.NewUserAPIKeyResourceVerifier(policy, reader)
}

type userAPIKeyResourceReader struct {
	store  *Store
	policy oauth.ResourceVerificationConfig
	client oauth.Client
}

func (r *userAPIKeyResourceReader) active(a artifactRecord, now time.Time) bool {
	p := r.policy
	return a.Kind == oauth.TokenAccess && a.Grant.Workload == nil && a.Grant.APIKeySource != nil && a.Grant.User != "" && a.APIKeyOnly && a.Grant.Tenant == p.TenantID && a.Grant.ClientID == p.ClientID && a.Grant.ClientVersion == p.ClientVersion && a.Grant.Resource == p.Resource && activeIntrospectionArtifact(a, now) && r.store.validAPIKeyLineage(a.Payload.APIKeyExchange, a.Grant, r.client)
}

func (r *userAPIKeyResourceReader) ReadUserAPIKeyResourceAccess(ctx context.Context, wire string) (out oauth.UserAPIKeyResourceAccessProjection, err error) {
	defer func() {
		if recover() != nil {
			out, err = oauth.UserAPIKeyResourceAccessProjection{}, oauth.ErrUnavailable
		}
	}()
	ctx, stop, err := r.store.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	s := r.store
	started := s.now()
	// Actual token lookup authenticates the issuer/environment/client/access
	// digest namespace; a source observation alone is never bearer custody.
	a, err := s.lookup(ctx, wire, r.client, []oauth.TokenKind{oauth.TokenAccess})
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
	first, err := s.observeAPIKey(ctx, a.Grant, r.client)
	if err != nil {
		return out, resourceAccessError(ctx, err)
	}
	if first.user == nil || first.organization != nil || !scopeSubset(scopes, first.grant()) || !now.Before(first.until()) {
		return out, oauth.ErrInvalidResourceToken
	}
	if err := s.readAPIKeyLineage(ctx, a, r.client, now); err != nil {
		return out, resourceAccessError(ctx, err)
	}
	current, err := s.lookup(ctx, wire, r.client, []oauth.TokenKind{oauth.TokenAccess})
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
	// SI-05/06: late token/lineage work requires a repeated current-owner pass,
	// but that later positive must not replace the first observation's cutoff.
	last, err := s.observeAPIKey(ctx, a.Grant, r.client)
	if err != nil {
		return out, resourceAccessError(ctx, err)
	}
	if last.user == nil || last.organization != nil || !scopeSubset(scopes, last.grant()) {
		return out, oauth.ErrInvalidResourceToken
	}
	if err := s.readAPIKeyLineage(ctx, a, r.client, now); err != nil {
		return out, resourceAccessError(ctx, err)
	}
	current, err = s.lookup(ctx, wire, r.client, []oauth.TokenKind{oauth.TokenAccess})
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
	if finished.Before(started) || !finished.Before(started.Add(20*time.Second)) {
		return out, oauth.ErrUnavailable
	}
	if !r.active(current, now) || !sameJSON(current, a) {
		return out, oauth.ErrInvalidResourceToken
	}
	until := resourceExpiry(started.Add(20*time.Second), a.ExpiresAt, a.Grant.ExpiresAt, a.Grant.APIKeySource.ExpiresAt, first.until(), last.until())
	if !now.Before(until) || !finished.Before(until) {
		return out, oauth.ErrInvalidResourceToken
	}
	for _, originalStart := range []time.Time{first.started(), last.started()} {
		if originalStart.Before(started) {
			started = originalStart
		}
	}
	owner := last.user.Owner
	if owner.Spec().Kind != apikey.OwnerUser || owner.Spec().UserID != a.Grant.User {
		return out, oauth.ErrInvalidResourceToken
	}
	lineage := a.Payload.APIKeyExchange
	return oauth.UserAPIKeyResourceAccessProjection{
		Issuer: s.config.Protocol.Issuer, Environment: s.config.Protocol.Environment, Owner: owner,
		APIKeyActor: a.Grant.APIKeySource.KeyID, TenantID: a.Grant.Tenant,
		ClientID: a.Grant.ClientID, ClientVersion: a.Grant.ClientVersion, Resource: a.Grant.Resource,
		Scopes: slices.Clone(scopes), Kind: a.Kind,
		Lineage:       oauth.UserAPIKeyResourceLineage{RootID: a.Grant.APIKeySource.RootID, RootVersion: lineage.RootVersion, ParentID: lineage.ParentID, ParentTokenType: lineage.ParentTokenType, ParentVersion: lineage.ParentVersion, TokenID: a.ID, Depth: lineage.Depth},
		ReadStartedAt: started, ValidUntil: until, TokenExpiresAt: resourceExpiry(a.ExpiresAt, a.Grant.ExpiresAt), CredentialExpiresAt: a.Grant.APIKeySource.ExpiresAt,
	}, nil
}

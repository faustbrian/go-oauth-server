package oauthpostgres

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"time"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

// NewSessionAccessResourceVerifier selects one trusted tenant and the same
// configured private client, issuer and resource as issuance. It borrows the
// native primary store and its existing lifecycle clock. There is no fallback
// to ID, opaque OAuth or API-key credentials. Cache policy, when selected,
// remains bounded by the original earliest authoritative read.
func NewSessionAccessResourceVerifier(owner *SessionAccessService, policy oauth.ResourceVerificationConfig) (*oauth.ResourceVerifier, error) {
	if owner != nil && owner.proofs != nil && owner.proofs.membership != nil {
		return nil, oauth.ErrInvalidRequest
	}
	reader, err := newSessionAccessResourceReader(owner, policy)
	if err != nil {
		return nil, err
	}
	return oauth.NewSessionAccessResourceVerifier(reader.policy, reader)
}

func newSessionAccessResourceReader(owner *SessionAccessService, policy oauth.ResourceVerificationConfig) (*sessionAccessResourceReader, error) {
	if owner == nil || owner.proofs == nil || owner.proofs.store == nil || owner.signer == nil {
		return nil, oauth.ErrInvalidRequest
	}
	s := owner.proofs.store
	selected := owner.proofs.client
	policy.Clock = s.config.Protocol.Clock
	policy, err := policy.Validated()
	if err != nil || policy.Issuer != s.config.Protocol.Issuer || policy.Environment != s.config.Protocol.Environment ||
		policy.ClientID != selected.ID || policy.ClientVersion != selected.Version || policy.Resource != owner.proofs.config.Resource ||
		!scopeSubset(policy.Scopes.Scopes(), owner.proofs.config.Scopes) {
		return nil, oauth.ErrInvalidRequest
	}
	// An OAuth-only browser store does not need a standalone authorization
	// reader until private verification is selected. Borrow the same primary
	// authority without mutating the already constructed store.
	policyStore := s.policy
	if policyStore == nil {
		policyStore, err = authority.NewAuthorityStore(s.pool.Raw(), s.config.Protocol.MaximumDuration)
		if err != nil {
			return nil, oauth.ErrInvalidRequest
		}
	}
	sessions, err := sessionpg.NewRepository(s.pool, s.config.Session.Repository)
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	return &sessionAccessResourceReader{owner: owner, policy: policy, sessions: sessions, authority: policyStore, membership: owner.proofs.membership}, nil
}

type sessionAccessResourceReader struct {
	owner      *SessionAccessService
	policy     oauth.ResourceVerificationConfig
	sessions   *sessionpg.Repository
	authority  *authority.AuthorityStore
	membership *sessionAccessMembershipPolicy
}

func (r *sessionAccessResourceReader) ReadSessionAccessResource(ctx context.Context, wire string) (out oauth.ResourceAccessProjection, err error) {
	if r.membership != nil {
		return out, oauth.ErrInvalidResourceToken
	}
	return r.readSessionAccessResource(ctx, wire, nil)
}

func (r *sessionAccessResourceReader) readSessionAccessResource(ctx context.Context, wire string, member *oauth.HumanMembershipResourceEvidence) (out oauth.ResourceAccessProjection, err error) {
	defer func() {
		if recover() != nil {
			out, err = oauth.ResourceAccessProjection{}, oauth.ErrUnavailable
		}
	}()
	s := r.owner.proofs.store
	ctx, cancel, err := s.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer cancel()
	start := s.now()
	proof, err := r.owner.signer.VerifySessionAccessJWT(ctx, wire)
	if err != nil {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if errors.Is(err, oauth.ErrInvalidRequest) || errors.Is(err, oauth.ErrAccessDenied) {
			return out, oauth.ErrInvalidResourceToken
		}
		return out, oauth.ErrUnavailable
	}
	keyRead := proof.ReadStartedAt().UTC().Truncate(time.Microsecond)
	if start.IsZero() || keyRead.IsZero() || keyRead.After(s.now()) {
		return out, oauth.ErrUnavailable
	}
	start = resourceExpiry(start, keyRead)
	payload := proof.Payload()
	defer clear(payload)
	claims, err := decodeSessionAccessClaims(payload)
	if err != nil || claims.Issuer != r.policy.Issuer.String() || claims.Environment != r.policy.Environment ||
		claims.Audience != r.policy.Resource || claims.TenantID != r.policy.TenantID || claims.ClientID != r.policy.ClientID ||
		claims.ClientVersion != r.policy.ClientVersion || !scopeSubset(claims.Scopes, r.owner.proofs.config.Scopes) {
		return out, oauth.ErrInvalidResourceToken
	}
	stored, err := r.readStoredGrant(ctx, claims.TenantID, claims.GrantID)
	if err != nil {
		return out, err
	}
	if err := r.matchesIssuance(ctx, stored, proof, payload); err != nil {
		return out, err
	}
	firstMembership, err := r.currentMembership(ctx, stored.Grant)
	if err != nil {
		return out, err
	}
	now, err := s.introspectionTime(ctx)
	if err != nil {
		return out, err
	}
	issuedAt := time.Unix(claims.IssuedAt, 0).UTC()
	expiry := time.Unix(claims.ExpiresAt, 0).UTC()
	if now.Before(issuedAt) || now.Before(stored.Grant.CreatedAt) || !now.Before(expiry) || !stored.Grant.ExpiresAt.Equal(expiry) {
		return out, oauth.ErrInvalidResourceToken
	}
	credentialExpiry, err := s.originalGrantAuthorityWithPolicy(ctx, stored.Grant, now, r.authority)
	if err != nil {
		return out, resourceAccessError(ctx, err)
	}
	sessionExpiry, err := r.currentSessionExpiry(ctx, stored.Grant, now)
	if err != nil {
		return out, err
	}
	// Repeat the joined native owner after the earlier authority reads, so
	// late grant/consent/signing changes cannot enter a fresh positive window.
	lastMembership, err := r.currentMembership(ctx, stored.Grant)
	if err != nil {
		return out, err
	}
	current, err := r.readStoredGrant(ctx, claims.TenantID, claims.GrantID)
	if err != nil {
		return out, err
	}
	if !sameJSON(current, stored) {
		return out, oauth.ErrInvalidResourceToken
	}
	now, err = s.introspectionTime(ctx)
	if err != nil {
		return out, err
	}
	finished := s.now()
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if r.membership != nil {
		start = resourceExpiry(start, firstMembership.ReadStartedAt, lastMembership.ReadStartedAt)
	}
	if finished.Before(start) || !finished.Before(start.Add(20*time.Second)) {
		return out, oauth.ErrUnavailable
	}
	until := resourceExpiry(start.Add(20*time.Second), expiry, stored.ConsentDeadline, sessionExpiry, credentialExpiry)
	if r.membership != nil {
		until = resourceExpiry(until, firstMembership.ValidUntil, lastMembership.ValidUntil)
		if member == nil {
			return out, oauth.ErrInvalidResourceToken
		}
		*member = firstMembership
	}
	if !now.Before(until) || !finished.Before(until) {
		return out, oauth.ErrInvalidResourceToken
	}
	return oauth.ResourceAccessProjection{Issuer: r.policy.Issuer, Environment: r.policy.Environment, TenantID: stored.Grant.Tenant,
		UserID: stored.Grant.User, ClientID: stored.Grant.ClientID, ClientVersion: stored.Grant.ClientVersion, Resource: stored.Grant.Resource,
		Scopes: claims.Scopes, Kind: oauth.TokenAccess, ReadStartedAt: start, ValidUntil: until,
		TokenExpiresAt: expiry, CredentialExpiresAt: resourceExpiry(credentialExpiry, sessionExpiry)}, nil
}

func (r *sessionAccessResourceReader) matchesIssuance(ctx context.Context, stored sessionAccessStoredGrant, proof oauth.VerifiedSessionAccessJWT, claimed []byte) error {
	o := r.owner
	s := o.proofs.store
	g := stored.Grant
	client, err := s.checkedClient(ctx, o.proofs.client)
	if err != nil {
		return resourceAccessError(ctx, err)
	}
	if g.ClientID != client.ID || g.ClientVersion != client.Version || g.ClientFingerprint != clientFingerprint(client) ||
		g.Resource != o.proofs.config.Resource || proof.KeyID() != stored.Issuance.Kid {
		return oauth.ErrInvalidResourceToken
	}
	digest, err := o.issuanceDigest(proof.Digest(), stored.Issuance.Digest.KeyVersion)
	if err != nil || subtle.ConstantTimeCompare(digest.Sum[:], stored.Issuance.Digest.Sum[:]) != 1 {
		return oauth.ErrInvalidResourceToken
	}
	expected, err := s.sessionAccessSnapshot(g, o.sessionAccessSubject(g), g.Version, stored.ConsentVersion)
	if err != nil {
		return oauth.ErrInvalidResourceToken
	}
	wire, err := encodeSessionAccessClaims(expected)
	if err != nil {
		return oauth.ErrInvalidResourceToken
	}
	defer clear(wire)
	if !bytes.Equal(wire, claimed) {
		return oauth.ErrInvalidResourceToken
	}
	return nil
}

func (r *sessionAccessResourceReader) currentSessionExpiry(ctx context.Context, g grantRecord, now time.Time) (time.Time, error) {
	original, err := sessionpg.OriginalSessionFromFields(g.Tenant, g.User, g.Source)
	if err != nil {
		return time.Time{}, oauth.ErrInvalidResourceToken
	}
	want, err := original.Bindings()
	if err != nil {
		return time.Time{}, oauth.ErrInvalidResourceToken
	}
	stored, err := r.sessions.Get(ctx, g.Tenant, want.SessionID)
	if err != nil {
		if errors.Is(err, sessionpg.ErrRecordAbsent) {
			return time.Time{}, oauth.ErrInvalidResourceToken
		}
		return time.Time{}, resourceAccessError(ctx, err)
	}
	got, err := stored.Session.Bindings()
	if err != nil || stored.Revoked || stored.FamilyRevoked || stored.CurrentFamilyVersion != want.FamilyVersion ||
		got.TenantID != want.TenantID || got.UserID != want.UserID || got.SessionID != want.SessionID || got.FamilyID != want.FamilyID ||
		got.Version != want.Version || got.FamilyVersion != want.FamilyVersion || got.Lookup != want.Lookup {
		return time.Time{}, oauth.ErrInvalidResourceToken
	}
	authority, err := got.Authority.Bindings()
	originalAuthority, oldErr := want.Authority.Bindings()
	if err != nil || oldErr != nil || authority != originalAuthority {
		return time.Time{}, oauth.ErrInvalidResourceToken
	}
	lifetime, err := stored.Session.Lifetime(now)
	if err != nil || !now.Before(lifetime.ExpiresAt) {
		return time.Time{}, oauth.ErrInvalidResourceToken
	}
	return lifetime.ExpiresAt, nil
}

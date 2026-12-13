package oauthpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	organization "github.com/faustbrian/go-organization"
)

// NewHumanMembershipSessionAccessResourceReader returns the trusted native
// reader for one explicitly member-bound session JWT issuer and organization.
// Signature, durable issuance/digest, all original human/session dimensions and
// both current membership passes are required; a sidecar alone authenticates
// nothing. Pool, clock and signer remain borrowed. No cache or migration is
// installed. Compose only with the root's explicit session-JWT membership
// verifier, not its ordinary opaque-token verifier or ID-token profile.
func NewHumanMembershipSessionAccessResourceReader(owner *SessionAccessService, policy oauth.HumanMembershipResourceVerificationConfig) (oauth.HumanMembershipResourceAccessReader, error) {
	if owner == nil || owner.proofs == nil || owner.proofs.membership == nil {
		return nil, oauth.ErrInvalidRequest
	}
	policy.Verification.Clock = owner.proofs.store.config.Protocol.Clock
	policy, err := policy.Validated()
	if err != nil || string(policy.OrganizationID) != string(owner.proofs.membership.organization) {
		return nil, oauth.ErrInvalidRequest
	}
	reader, err := newSessionAccessResourceReader(owner, policy.Verification)
	if err != nil {
		return nil, err
	}
	return &humanMembershipSessionAccessReader{reader: reader}, nil
}

type humanMembershipSessionAccessReader struct{ reader *sessionAccessResourceReader }

func (r *humanMembershipSessionAccessReader) ReadHumanMembershipResourceAccess(ctx context.Context, wire string) (oauth.HumanMembershipResourceAccessProjection, error) {
	var membership oauth.HumanMembershipResourceEvidence
	access, err := r.reader.readSessionAccessResource(ctx, wire, &membership)
	if err != nil {
		return oauth.HumanMembershipResourceAccessProjection{}, err
	}
	return oauth.HumanMembershipResourceAccessProjection{Access: access, Membership: membership}, nil
}

func (r *sessionAccessResourceReader) readStoredGrant(ctx context.Context, tenant identity.TenantID, grantID string) (sessionAccessStoredGrant, error) {
	s := r.owner.proofs.store
	stored, err := s.readSessionAccessGrant(ctx, tenant, grantID)
	if err != nil || r.membership == nil {
		return stored, err
	}
	membership, err := s.readSessionAccessMembership(ctx, stored.Grant)
	if err != nil {
		return sessionAccessStoredGrant{}, err
	}
	if membership.OrganizationID != r.membership.organization {
		return sessionAccessStoredGrant{}, oauth.ErrInvalidResourceToken
	}
	stored.Grant.SessionMembership, stored.Issuance.Membership = &membership, &membership
	return stored, nil
}

func (r *sessionAccessResourceReader) currentMembership(ctx context.Context, g grantRecord) (oauth.HumanMembershipResourceEvidence, error) {
	if r.membership == nil {
		if g.SessionMembership != nil {
			return oauth.HumanMembershipResourceEvidence{}, oauth.ErrInvalidResourceToken
		}
		return oauth.HumanMembershipResourceEvidence{}, nil
	}
	o, err := r.membership.owner.CredentialAuthority().ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{TenantID: g.Tenant, OrganizationID: r.membership.organization, ActorID: g.User})
	if err != nil {
		return oauth.HumanMembershipResourceEvidence{}, resourceAccessError(ctx, membershipAccessError(ctx, err))
	}
	return sessionAccessMembershipEvidence(g, o, r.owner.proofs.store.membershipObservationTime())
}

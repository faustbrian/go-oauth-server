package oauthpostgres

import (
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	organization "github.com/faustbrian/go-organization"
)

// sessionAccessMembershipSource is an immutable issuance projection, not
// current authority. The selected original session and real member read must
// agree before it enters the proof commitment or the issuance-linked sidecar.
type sessionAccessMembershipSource struct {
	TenantID                      identity.TenantID `json:"tenant_id"`
	OrganizationID                organization.ID   `json:"organization_id"`
	UserID                        identity.UserID   `json:"user_id"`
	OrganizationVersion           uint64            `json:"organization_version"`
	OrganizationCredentialVersion uint64            `json:"organization_credential_version"`
	MemberVersion                 uint64            `json:"member_version"`
	AuthorizationVersion          uint64            `json:"authorization_version"`
}

func (sessionAccessMembershipSource) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("session access membership(redacted)"))
}

func (m sessionAccessMembershipSource) valid() bool {
	return (organization.CredentialAuthorityQuery{TenantID: m.TenantID, OrganizationID: m.OrganizationID, ActorID: m.UserID}).Validate() == nil &&
		m.UserID != "" && m.OrganizationVersion > 0 && m.OrganizationCredentialVersion > 0 && m.MemberVersion > 0 && m.AuthorizationVersion > 0
}

func sessionAccessMembershipFromObservation(g grantRecord, o organization.CredentialAuthorityObservation, now time.Time) (sessionAccessMembershipSource, error) {
	q := organization.CredentialAuthorityQuery{TenantID: g.Tenant, OrganizationID: o.OrganizationID, ActorID: g.User}
	if o.Validate(q, now) != nil {
		return sessionAccessMembershipSource{}, oauth.ErrAccessDenied
	}
	original, err := sessionpg.OriginalSessionFromFields(g.Tenant, g.User, g.Source)
	if err != nil {
		return sessionAccessMembershipSource{}, oauth.ErrAccessDenied
	}
	spec, err := original.Bindings()
	if err != nil {
		return sessionAccessMembershipSource{}, oauth.ErrAccessDenied
	}
	a, err := spec.Authority.Bindings()
	key, keyErr := organization.OrganizationSessionScope(g.Tenant, o.OrganizationID)
	if err != nil || keyErr != nil || !a.Organization.Present || a.ActiveOrganizationID != string(o.OrganizationID) ||
		a.Organization.Binding.ScopeKey != key || a.Organization.Binding.Version != o.Version || g.Workload != nil || g.APIKeySource != nil {
		return sessionAccessMembershipSource{}, oauth.ErrAccessDenied
	}
	return sessionAccessMembershipSource{TenantID: g.Tenant, OrganizationID: o.OrganizationID, UserID: g.User,
		OrganizationVersion: o.Version, OrganizationCredentialVersion: o.CredentialVersion,
		MemberVersion: o.Actor.Version, AuthorizationVersion: o.Actor.AuthorizationVersion}, nil
}

func sessionAccessMembershipEvidence(g grantRecord, o organization.CredentialAuthorityObservation, now time.Time) (oauth.HumanMembershipResourceEvidence, error) {
	got, err := sessionAccessMembershipFromObservation(g, o, now)
	if err != nil || g.SessionMembership == nil || got != *g.SessionMembership {
		return oauth.HumanMembershipResourceEvidence{}, oauth.ErrInvalidResourceToken
	}
	return oauth.HumanMembershipResourceEvidence{TenantID: got.TenantID, OrganizationID: apikey.OrganizationID(got.OrganizationID), UserID: got.UserID,
		OrganizationVersion: got.OrganizationVersion, OrganizationCredentialVersion: got.OrganizationCredentialVersion,
		MemberVersion: got.MemberVersion, AuthorizationVersion: got.AuthorizationVersion,
		ReadStartedAt: o.ReadStartedAt, VerifiedAt: o.VerifiedAt, ValidUntil: o.ValidUntil}, nil
}

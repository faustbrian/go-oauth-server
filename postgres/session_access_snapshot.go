package oauthpostgres

import (
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	organization "github.com/faustbrian/go-organization"
)

// sessionAccessSnapshot projects the exact source already held in the issuer's
// grant. Use this same projection when checking a verified JWT against durable
// issuance. This does not read current authority or extend any source lifetime.
func (s *Store) sessionAccessSnapshot(g grantRecord, subject string, grantVersion, consentVersion uint64) (sessionAccessClaims, error) {
	original, err := sessionpg.OriginalSessionFromFields(g.Tenant, g.User, g.Source)
	if err != nil {
		return sessionAccessClaims{}, oauth.ErrAccessDenied
	}
	source, err := original.Bindings()
	if err != nil {
		return sessionAccessClaims{}, oauth.ErrAccessDenied
	}
	authority, err := source.Authority.Bindings()
	// A completed password/MFA source carries its factor authority; every
	// other source must hold none.
	if err != nil || authority.Factor.Present != (original.MFAAuthentication() != session.MFAAuthentication{}) || authority.Passkey.Present {
		return sessionAccessClaims{}, oauth.ErrAccessDenied
	}
	if authority.Organization.Present != (g.SessionMembership != nil) {
		return sessionAccessClaims{}, oauth.ErrAccessDenied
	}
	if g.SessionMembership != nil {
		m := g.SessionMembership
		key, err := organization.OrganizationSessionScope(g.Tenant, m.OrganizationID)
		if err != nil || !m.valid() || m.TenantID != g.Tenant || m.UserID != g.User || string(m.OrganizationID) != authority.ActiveOrganizationID || m.OrganizationVersion != authority.Organization.Binding.Version || key != authority.Organization.Binding.ScopeKey {
			return sessionAccessClaims{}, oauth.ErrAccessDenied
		}
	}
	if g.Workload != nil || g.APIKeySource != nil || g.CreatedAt.IsZero() || g.ExpiresAt.Nanosecond() != 0 {
		return sessionAccessClaims{}, oauth.ErrAccessDenied
	}
	lineage := sessionAccessClaimSource{
		SessionID: source.SessionID, SessionVersion: source.Version,
		FamilyID: source.FamilyID, FamilyVersion: source.FamilyVersion,
	}
	return sessionAccessClaims{
		Issuer: s.config.Protocol.Issuer.String(), Environment: s.config.Protocol.Environment,
		Audience: g.Resource, Subject: subject, TenantID: g.Tenant,
		ClientID: g.ClientID, ClientVersion: g.ClientVersion,
		GrantID: g.ID, GrantVersion: grantVersion,
		ConsentID: g.ConsentID, ConsentVersion: consentVersion, ConsentGeneration: g.ConsentGeneration,
		Root: lineage, Parent: lineage,
		Authority: sessionAccessClaimAuthority{
			Global: authority.Global.Version, Tenant: authority.Tenant.Version, User: authority.User.Version,
			Identifier: authority.Identifier.Version, Credential: authority.Credential.Version,
			Authorization: authority.Authorization.Version, Session: authority.Session.Version,
			Family: authority.SessionFamily.Version,
		},
		SigningCompromiseEpoch: 1, Purpose: "session_access", IssuedAt: g.CreatedAt.Unix(),
		ExpiresAt: g.ExpiresAt.Unix(), Scopes: g.Scopes,
		Membership: claimMembership(g.SessionMembership),
	}, nil
}

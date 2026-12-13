package oauthpostgres

import (
	"context"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/jackc/pgx/v5"
)

func (s *Store) insertSessionAccessMembership(ctx context.Context, w kernel.Work, g grantRecord, issued sessionAccessIssuance) error {
	if !sameJSON(g.SessionMembership, issued.Membership) {
		return identity.ForbiddenError{}
	}
	m := issued.Membership
	if m == nil {
		return nil
	}
	if !m.valid() || m.TenantID != g.Tenant || m.UserID != g.User {
		return identity.ForbiddenError{}
	}
	n, err := w.Exec(ctx, `INSERT INTO `+s.schema+`.session_access_memberships
	 (grant_id,organization_id,organization_version,organization_credential_version,member_version,authorization_version)
	 VALUES($1,$2,$3::numeric,$4::numeric,$5::numeric,$6::numeric)`,
		g.ID, string(m.OrganizationID), strconv.FormatUint(m.OrganizationVersion, 10),
		strconv.FormatUint(m.OrganizationCredentialVersion, 10), strconv.FormatUint(m.MemberVersion, 10), strconv.FormatUint(m.AuthorizationVersion, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func (s *Store) readSessionAccessMembership(ctx context.Context, g grantRecord) (sessionAccessMembershipSource, error) {
	m := sessionAccessMembershipSource{TenantID: g.Tenant, UserID: g.User}
	var organizationVersion, credentialVersion, memberVersion, authorizationVersion string
	err := s.pool.Raw().QueryRow(ctx, `SELECT organization_id,organization_version::text,
 organization_credential_version::text,member_version::text,authorization_version::text
 FROM `+s.schema+`.session_access_memberships WHERE grant_id=$1`, g.ID).Scan(
		&m.OrganizationID, &organizationVersion, &credentialVersion, &memberVersion, &authorizationVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return sessionAccessMembershipSource{}, oauth.ErrInvalidResourceToken
	}
	if err != nil {
		return sessionAccessMembershipSource{}, publicError(ctx, err, oauth.ErrInvalidResourceToken)
	}
	for _, version := range []struct {
		wire   string
		target *uint64
	}{
		{organizationVersion, &m.OrganizationVersion}, {credentialVersion, &m.OrganizationCredentialVersion},
		{memberVersion, &m.MemberVersion}, {authorizationVersion, &m.AuthorizationVersion},
	} {
		value, err := strconv.ParseUint(version.wire, 10, 64)
		if err != nil || value == 0 {
			return sessionAccessMembershipSource{}, oauth.ErrUnavailable
		}
		*version.target = value
	}
	if !m.valid() || m.TenantID != g.Tenant || m.UserID != g.User {
		return sessionAccessMembershipSource{}, oauth.ErrInvalidResourceToken
	}
	return m, nil
}

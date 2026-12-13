package oauthpostgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// SessionAccessMembershipMigrationSource appends opt-in original human member
// provenance to private JWT issuance. Base must install SessionAccessMigrationSource
// in the same schema; Version follows all Base versions. Install before selecting
// the native bearer-membership proof service. Existing grants are not adopted,
// rewritten or interpreted as member-bound. Disabling the service is rollback;
// retained original lineage has no destructive down migration.
type SessionAccessMembershipMigrationSource struct {
	Base    migrations.Source
	Schema  string
	Version migrations.Version
}

func (s SessionAccessMembershipMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "oauth_session_membership_migration"}
	if ctx == nil || s.Base == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, invalid
	}
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, invalid
		}
	}
	statement := strings.ReplaceAll(sessionAccessMembershipSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	next, err := migrations.NewMigration(s.Version, "oauth_session_access_memberships", migrations.TransactionModeDefault, statement, "")
	if err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), next), nil
}

// Only the new empty sidecar and its PK are created. The existing issuance FK
// lock acquisition is bounded; no existing rows are scanned or backfilled.
const sessionAccessMembershipSchemaSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.session_access_memberships(
 grant_id @schema@.scope_id PRIMARY KEY REFERENCES @schema@.session_access_issuances(grant_id) ON DELETE CASCADE,
 organization_id @schema@.scope_id NOT NULL,
 organization_version numeric(20,0) NOT NULL CHECK(organization_version BETWEEN 1 AND 18446744073709551615),
 organization_credential_version numeric(20,0) NOT NULL CHECK(organization_credential_version BETWEEN 1 AND 18446744073709551615),
 member_version numeric(20,0) NOT NULL CHECK(member_version BETWEEN 1 AND 18446744073709551615),
 authorization_version numeric(20,0) NOT NULL CHECK(authorization_version BETWEEN 1 AND 18446744073709551615)
);
`

package oauthpostgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserInfoBearerMigrationSource appends an empty, digest-only owner locator to
// the complete installed OAuth history. Install before selecting the bearer
// constructors. No old bearer can be recovered from client-bound hashes, so no
// backfill is attempted. Normal new issuance/refresh adds eligible locators in
// the original Work. Rollback selects the old constructors and retains rows.
// The new empty table needs no scan/build of existing artifacts; its FK takes a
// short existing-table lock bounded by lock_timeout. Bound the runner context.
type UserInfoBearerMigrationSource struct {
	Base    migrations.Source
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserInfoBearerMigrationSource{}

// Load returns independent forward-only history and preserves cancellation.
// It performs no IO and never adopts existing objects or rewrites old steps.
func (s UserInfoBearerMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Base == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_userinfo_bearer_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, identity.InvalidInputError{Field: "oauth_userinfo_bearer_migration"}
	}
	for _, step := range history {
		if step.Version() >= s.Version {
			return nil, identity.InvalidInputError{Field: "oauth_userinfo_bearer_migration"}
		}
	}
	next, err := migrations.NewMigration(s.Version, "oauth_userinfo_bearer_locator", migrations.TransactionModeDefault, strings.ReplaceAll(userInfoBearerSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize()), "")
	if err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), next), nil
}

const userInfoBearerSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.userinfo_bearer_locators (
 digest_version bigint NOT NULL CHECK(digest_version BETWEEN 1 AND 4294967295),
 digest bytea NOT NULL CHECK(octet_length(digest)=32 AND digest<>decode(repeat('00',32),'hex')),
 artifact_id @schema@.scope_id NOT NULL UNIQUE REFERENCES @schema@.artifacts(artifact_id) ON DELETE CASCADE,
 PRIMARY KEY(digest_version,digest)
);
`

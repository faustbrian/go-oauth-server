package oauthpostgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// SessionAccessMigrationSource appends optional digest-only private access-JWT
// issuance custody. Base must install the OAuth grants and public signing-key
// history in the same Schema; Version must follow every Base version. Install
// before enabling authenticated-session JWT exchange. It does not activate that
// profile or change standard opaque artifacts. Grant claims and lifecycle, and
// terminal signing-key compromise state, remain in their existing tables.
// Rollback disables issuance without erasing grant-to-key provenance.
type SessionAccessMigrationSource struct {
	Base    migrations.Source
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = SessionAccessMigrationSource{}

// Load appends one forward-only transaction and returns independently owned
// history. It preserves context cancellation and errors from the base source.
func (s SessionAccessMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Base == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_session_access_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, identity.InvalidInputError{Field: "oauth_session_access_migration"}
	}
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, identity.InvalidInputError{Field: "oauth_session_access_migration"}
		}
	}
	statement := strings.ReplaceAll(sessionAccessSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	next, err := migrations.NewMigration(s.Version, "oauth_session_access_issuances", migrations.TransactionModeDefault, statement, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), next), nil
}

// As with ClientRegistrationMigrationSource, bound acquisition of the FK locks
// on existing authorities; no existing rows need validation or rewriting.
const sessionAccessSchemaSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.session_access_issuances(
 grant_id @schema@.scope_id PRIMARY KEY REFERENCES @schema@.grants(grant_id),
 digest_version bigint NOT NULL CHECK(digest_version BETWEEN 1 AND 4294967295),
 digest bytea NOT NULL CHECK(octet_length(digest)=32 AND digest<>decode(repeat('00',32),'hex')),
 kid @schema@.scope_id NOT NULL REFERENCES @schema@.signing_keys(kid),
 UNIQUE(digest_version,digest)
);
`

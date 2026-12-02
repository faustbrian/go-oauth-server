package oauthpostgres_test

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

type sessionAccessMigrationHistory struct {
	steps []migrations.Migration
	err   error
}

func (s sessionAccessMigrationHistory) Load(context.Context) ([]migrations.Migration, error) {
	return s.steps, s.err
}

func sessionAccessMigrationBase(schema string) migrations.Source {
	return oauthpostgres.SigningMigrationSource{
		Base:    oauthpostgres.MigrationSource{Schema: schema, Version: 7000},
		Schema:  schema,
		Version: 7001,
	}
}

func TestSessionAccessHistoryAppendsOneForwardOnlyIssuanceTable(t *testing.T) {
	ctx := context.Background()
	base := sessionAccessMigrationBase("oauth_store")
	before, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := oauthpostgres.SessionAccessMigrationSource{Base: base, Schema: "oauth_store", Version: 7002}
	history, err := source.Load(ctx)
	if err != nil || len(history) != len(before)+1 {
		t.Fatal("private session access history did not append exactly one migration", err)
	}
	for i, prior := range before {
		if history[i].Version() != prior.Version() || history[i].Checksum() != prior.Checksum() {
			t.Fatal("optional private access migration changed installed OAuth or signing history")
		}
	}
	next := history[len(before)]
	if next.Version() != 7002 || next.Name() != "oauth_session_access_issuances" || next.TransactionMode() != migrations.TransactionModeDefault || next.DownSQL() != "" {
		t.Fatal("private access migration lost its permanent allocation or forward-only transaction")
	}

	// These are the complete sidecar columns: authoritative claims, grant
	// lifecycle and terminal signing-key state retain their existing owners.
	const expected = `SET LOCAL lock_timeout = '5s';
CREATE TABLE "oauth_store".session_access_issuances(
 grant_id "oauth_store".scope_id PRIMARY KEY REFERENCES "oauth_store".grants(grant_id),
 digest_version bigint NOT NULL CHECK(digest_version BETWEEN 1 AND 4294967295),
 digest bytea NOT NULL CHECK(octet_length(digest)=32 AND digest<>decode(repeat('00',32),'hex')),
 kid "oauth_store".scope_id NOT NULL REFERENCES "oauth_store".signing_keys(kid),
 UNIQUE(digest_version,digest)
);
`
	if next.UpSQL() != expected {
		t.Fatal("private access sidecar changed its exact schema-qualified identity, digest or local-key constraints")
	}
}

func TestSessionAccessHistoryOwnsReturnedPrefixAndDoesNotMutateBase(t *testing.T) {
	ctx := context.Background()
	before, err := sessionAccessMigrationBase("oauth_store").Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	backing := make([]migrations.Migration, len(before)+1)
	copy(backing, before)
	source := oauthpostgres.SessionAccessMigrationSource{
		Base:    sessionAccessMigrationHistory{steps: backing[:len(before)]},
		Schema:  "oauth_store",
		Version: 7002,
	}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if backing[len(before)].Version() != 0 {
		t.Fatal("appending private access history reused the base source's backing array")
	}
	history[0] = history[len(history)-1]
	reloaded, err := source.Load(ctx)
	if err != nil || reloaded[0].Checksum() != before[0].Checksum() {
		t.Fatal("caller mutation changed the installed migration prefix", err)
	}
}

func TestSessionAccessHistoryQualifiesTheSelectedDedicatedSchema(t *testing.T) {
	history, err := (oauthpostgres.SessionAccessMigrationSource{
		Base:    sessionAccessMigrationBase("private_access"),
		Schema:  "private_access",
		Version: migrations.Version(math.MaxInt64),
	}).Load(context.Background())
	if err != nil {
		t.Fatal("maximum valid permanent allocation was rejected", err)
	}
	statement := history[len(history)-1].UpSQL()
	if strings.Contains(statement, "@schema@") || strings.Contains(statement, "oauth_store") || strings.Count(statement, `"private_access".`) != 5 {
		t.Fatal("selected private access schema was not applied to the table, both domains and both references")
	}
}

func TestSessionAccessHistoryRejectsInvalidSchemaAndVersionAllocations(t *testing.T) {
	base := sessionAccessMigrationBase("oauth_store")
	before, err := base.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		source oauthpostgres.SessionAccessMigrationSource
	}{
		{"nil-base", oauthpostgres.SessionAccessMigrationSource{Schema: "oauth_store", Version: 7002}},
		{"empty-base", oauthpostgres.SessionAccessMigrationSource{Base: sessionAccessMigrationHistory{}, Schema: "oauth_store", Version: 7002}},
		{"zero-version", oauthpostgres.SessionAccessMigrationSource{Base: base, Schema: "oauth_store"}},
		{"overflow-version", oauthpostgres.SessionAccessMigrationSource{Base: base, Schema: "oauth_store", Version: migrations.Version(math.MaxInt64) + 1}},
		{"occupied-version", oauthpostgres.SessionAccessMigrationSource{Base: base, Schema: "oauth_store", Version: 7001}},
		{"earlier-version", oauthpostgres.SessionAccessMigrationSource{Base: base, Schema: "oauth_store", Version: 6999}},
		{"earlier-than-nonterminal-step", oauthpostgres.SessionAccessMigrationSource{Base: sessionAccessMigrationHistory{steps: []migrations.Migration{before[1], before[0]}}, Schema: "oauth_store", Version: 7001}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var invalid identity.InvalidInputError
			if history, err := tc.source.Load(context.Background()); !errors.As(err, &invalid) || len(history) != 0 {
				t.Fatal("invalid private access migration allocation was accepted", err)
			}
		})
	}
	for _, schema := range []string{"", "public", "identity", "information_schema", "pg_private", "OAuth", "1oauth", "oauth;select", strings.Repeat("a", 64)} {
		t.Run("schema-"+schema, func(t *testing.T) {
			source := oauthpostgres.SessionAccessMigrationSource{Base: base, Schema: schema, Version: 7002}
			var invalid identity.InvalidInputError
			if history, err := source.Load(context.Background()); !errors.As(err, &invalid) || len(history) != 0 {
				t.Fatal("invalid or reserved private access schema was accepted", err)
			}
		})
	}
}

func TestSessionAccessHistoryPreservesContextAndBaseFailures(t *testing.T) {
	source := oauthpostgres.SessionAccessMigrationSource{Base: sessionAccessMigrationBase("oauth_store"), Schema: "oauth_store", Version: 7002}
	var invalid identity.InvalidInputError
	if history, err := source.Load(nil); !errors.As(err, &invalid) || len(history) != 0 {
		t.Fatal("nil private access migration context was accepted", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || len(history) != 0 {
		t.Fatal("private access migration cancellation was lost", err)
	}
	failure := errors.New("base unavailable")
	source.Base = sessionAccessMigrationHistory{err: failure}
	if history, err := source.Load(context.Background()); !errors.Is(err, failure) || len(history) != 0 {
		t.Fatal("private access migration concealed its base failure", err)
	}
}

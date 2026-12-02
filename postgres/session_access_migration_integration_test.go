//go:build integration

package oauthpostgres_test

import (
	"errors"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSessionAccessHistoryPreservesExistingGrantsAndSigningKeys(t *testing.T) {
	ctx, pool, db := isolatedPostgres(t, false)
	const schema = "oauth_session_test"
	base := oauthpostgres.MigrationSource{Schema: schema, Version: 7000}
	signing := oauthpostgres.SigningMigrationSource{Base: base, Schema: schema, Version: 7001}
	extension := oauthpostgres.SessionAccessMigrationSource{Base: signing, Schema: schema, Version: 7002}
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(source migrations.Source) {
		t.Helper()
		runner, err := migrations.NewRunner(source, backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply OAuth migration history", err)
		}
	}
	apply(signing)

	var installed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('oauth_session_test.session_access_issuances') IS NOT NULL`).Scan(&installed); err != nil || installed {
		t.Fatal("private storage must remain opt-in", err)
	}
	// Scope fixtures only: source-session and key material are not interpreted
	// here. Existing OAuth integration independently verifies actual custody.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO oauth_session_test.grants
(grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version)
SELECT id,'tenant','user','client',1,decode(repeat('01',32),'hex'),'[{}]','["read"]','https://resource.example','active',statement_timestamp(),statement_timestamp()+interval '1 minute',1
FROM (VALUES ('grant-a'),('grant-b')) AS grants(id);
INSERT INTO oauth_session_test.signing_keys(kid,slot,public_key,state,published_at)
VALUES('key-a',1,'{}','published',statement_timestamp())`); err != nil {
		t.Fatal("populate preceding OAuth history", err)
	}
	apply(extension)
	apply(extension)
	var grants, keys int
	if err := pool.Raw().QueryRow(ctx, `SELECT
	(SELECT count(*) FROM oauth_session_test.grants WHERE version=1 AND state='active'),
	(SELECT count(*) FROM oauth_session_test.signing_keys WHERE kid='key-a' AND state='published')`).Scan(&grants, &keys); err != nil || grants != 2 || keys != 1 {
		t.Fatal("private storage migration changed existing grant or signing state", err)
	}
	insert := func(grant, kid string, version int64, digest byte) error {
		commitment := make([]byte, 32)
		commitment[0] = digest
		_, err := pool.Raw().Exec(ctx, `INSERT INTO oauth_session_test.session_access_issuances
(grant_id,digest_version,digest,kid) VALUES($1,$2,$3,$4)`, grant, version, commitment, kid)
		return err
	}
	if err := insert("grant-a", "key-a", 1, 1); err != nil {
		t.Fatal("store legitimate digest-to-authority link", err)
	}
	for _, trial := range []struct {
		name, grant, kid, sqlState string
		version                    int64
		digest                     byte
	}{
		{"second issuance for grant", "grant-a", "key-a", "23505", 1, 2},
		{"duplicate keyed digest", "grant-b", "key-a", "23505", 1, 1},
		{"unknown signing key", "grant-b", "other-key", "23503", 1, 2},
		{"unknown grant", "other-grant", "key-a", "23503", 1, 2},
		{"zero digest", "grant-b", "key-a", "23514", 1, 0},
		{"invalid digest version", "grant-b", "key-a", "23514", 0, 2},
	} {
		t.Run(trial.name, func(t *testing.T) {
			var pgErr *pgconn.PgError
			if err := insert(trial.grant, trial.kid, trial.version, trial.digest); !errors.As(err, &pgErr) || pgErr.Code != trial.sqlState {
				t.Fatal("unexpected issuance constraint result", err)
			}
		})
	}
}

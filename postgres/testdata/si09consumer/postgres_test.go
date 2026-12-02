package si09consumer_test

import (
	"context"
	"database/sql"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	database "github.com/faustbrian/go-postgres"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const tenant = "si09-tenant"

// A fresh database is insufficient isolation for the audit owner's fixed roles.
// Borrow only the explicitly identified disposable loopback cluster, and remove
// only a generated database and roles proven absent before this test.
func isolatedPostgres(t *testing.T) (context.Context, *database.Pool, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("OAUTH_POSTGRES_TEST_DSN")
	expected := os.Getenv("OAUTH_POSTGRES_TEST_DATA_DIRECTORY")
	c, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || c.Host != "127.0.0.1" || c.Port == 0 || c.Database == "" || len(expected) > 4096 || !filepath.IsAbs(expected) || filepath.Clean(expected) != expected {
		t.Fatal("explicit task-owned loopback PG18 DSN and exact expected data directory required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.ConnectConfig(ctx, c)
	if err != nil {
		t.Fatal("disposable PostgreSQL unavailable")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if admin.Close(bounded) != nil {
			t.Error("administrative connection cleanup failed")
		}
	})
	var directory string
	var version, roles int
	if err := admin.QueryRow(ctx, "SHOW data_directory").Scan(&directory); err != nil || directory != expected {
		t.Fatal("connection is not the exact borrowed task-owned cluster")
	}
	if err := admin.QueryRow(ctx, "SELECT current_setting('server_version_num')::integer").Scan(&version); err != nil || version < 180000 || version >= 190000 {
		t.Fatal("explicit PostgreSQL18 fixture required")
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname IN ('audit_writer','audit_reader','audit_retention')`).Scan(&roles); err != nil || roles != 0 {
		t.Fatal("pre-existing audit roles are not task-owned")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		var dependencies int
		if err := admin.QueryRow(bounded, `SELECT
 (SELECT count(*) FROM pg_shdepend d JOIN pg_roles r ON d.refclassid='pg_authid'::regclass AND d.refobjid=r.oid WHERE r.rolname IN ('audit_writer','audit_reader','audit_retention')) +
 (SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON m.roleid=r.oid OR m.member=r.oid WHERE r.rolname IN ('audit_writer','audit_reader','audit_retention'))`).Scan(&dependencies); err != nil || dependencies != 0 {
			t.Error("owned audit-role cleanup refused: roles remain in use")
			return
		}
		if _, err := admin.Exec(bounded, "DROP ROLE IF EXISTS audit_writer,audit_reader,audit_retention"); err != nil {
			t.Error("owned audit-role cleanup failed")
		}
	})
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("database-name entropy unavailable")
	}
	name := "oauth_si09_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("owned database creation failed")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(bounded, "DROP DATABASE "+quoted); err != nil {
			t.Error("owned database cleanup failed")
		}
	})
	c.Database = name
	c.RuntimeParams["search_path"] = "public"
	db := stdlib.OpenDB(*c)
	t.Cleanup(func() {
		if db.Close() != nil {
			t.Error("migration pool cleanup failed")
		}
	})
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(native *database.PoolConfig) error {
		native.ConnConfig.Database = name
		native.ConnConfig.RuntimeParams["search_path"] = "public"
		return nil
	}})
	if err != nil {
		t.Fatal("owned primary pool unavailable")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if pool.Close(bounded) != nil {
			t.Error("primary pool cleanup failed")
		}
	})
	var actual string
	if err := pool.Raw().QueryRow(ctx, "SELECT current_database()").Scan(&actual); err != nil || actual != name {
		t.Fatal("primary pool did not select exact owned database")
	}
	if err := db.QueryRowContext(ctx, "SELECT current_database()").Scan(&actual); err != nil || actual != name {
		t.Fatal("migration pool did not select exact owned database")
	}
	return ctx, pool, db
}

func installSelectedOwners(t *testing.T, ctx context.Context, pool *database.Pool, db *sql.DB) {
	t.Helper()
	prepared := kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	admitted := kernel.AdmissionPreparationMigrationSource{Base: prepared, Version: 11}
	directory := kernel.DirectoryAuthorityMigrationSource{Base: admitted, Version: 12, GlobalAuthorityID: "deployment", TenantIDs: []identity.TenantID{tenant}}
	keyed := kernel.RequestKeyMigrationSource{Base: directory, Version: 13}
	requestPreparation := kernel.RequestKeyPreparationMigrationSource{Base: keyed, Version: 14}
	kernelSource := kernel.CounterPreparationMigrationSource{Base: requestPreparation, Version: 15}
	riskBase := riskpg.MigrationSource{Schema: "risk_store", Version: 1}
	riskIssuance := riskpg.IssuanceIDMigrationSource{Base: riskBase, Version: 2}
	riskReservation := riskpg.ReservationMigrationSource{Base: riskIssuance, Version: 3}
	riskCounter := riskpg.CounterMigrationSource{Base: riskReservation, Version: 4}
	riskSource := riskpg.LockoutMigrationSource{Base: riskCounter, Version: 5}
	oauthSource := oauthpostgres.WorkloadMigrationSource{Base: oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 1}, Schema: "oauth_store", Version: 2}
	var histories []migrationdb.CommandHistory
	var batches []migrationdb.CommandBatch
	receipts := 0
	add := func(namespace string, source migrations.Source, preflight string) {
		t.Helper()
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("native migration source unavailable", namespace, err)
		}
		histories = append(histories, migrationdb.CommandHistory{Namespace: namespace, Source: history})
		batches = append(batches, migrationdb.CommandBatch{Namespace: namespace, Migrations: history, Preflight: preflight})
		receipts += len(history)
	}
	add("identity", kernelSource, "")
	add("risk", riskSource, "")
	// The authority owner's historical v1 is reserved for policy manifests;
	// its independently selectable subject-authority history starts at v2.
	authoritySQL, err := authority.AuthoritySchemaMigration(2)
	if err != nil {
		t.Fatal("authorization authority migration source failed", err)
	}
	authorityMigration, err := migrations.NewMigration(migrations.Version(authoritySQL.Version), authoritySQL.Name, migrations.TransactionModeDefault, authoritySQL.Up, authoritySQL.Down)
	if err != nil {
		t.Fatal("authorization authority migration adaptation failed", err)
	}
	add("authorization", migrationHistory{authorityMigration}, "")
	for _, owner := range []struct {
		namespace string
		files     fs.FS
		preflight string
	}{{"audit", auditpg.Migrations(), auditpg.FreshInstallPreflightSQL()}, {"outbox", outboxpg.Migrations(), ""}, {"identity_outbox", lifecyclepg.Migrations(), ""}} {
		source, err := migrations.NewFSSource(migrationFiles{owner.files}, ".")
		if err != nil {
			t.Fatal("native filesystem migration source failed", owner.namespace, err)
		}
		add(owner.namespace, source, owner.preflight)
	}
	rateSQL := ratepg.SchemaMigration()
	rateMigration, err := migrations.NewMigration(1, rateSQL.Name, migrations.TransactionModeDefault, rateSQL.Up, rateSQL.Down)
	if err != nil {
		t.Fatal("HTTP rate migration adaptation failed", err)
	}
	add("http_rate", migrationHistory{rateMigration}, "")
	add("oauth", oauthSource, "")
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal("native migration backend construction failed", err)
	}
	owned, err := backend.AcquireCommand(ctx)
	if err != nil {
		t.Fatal("native migration command acquisition failed", err)
	}
	defer func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := owned.Release(bounded); err != nil {
			t.Error("migration owner did not drain", err)
		}
	}()
	request := migrationdb.CommandRequest{ID: "si09_selected_owner_install", Fingerprint: randomKey(t), IdempotencyDigest: randomKey(t), Histories: histories, Batches: batches}
	first, err := owned.Execute(ctx, request)
	if err != nil || !first.Complete() || len(first.Receipts()) != receipts {
		t.Fatal("selected real owner migrations failed", err)
	}
	replayed, err := owned.Execute(ctx, request)
	if err != nil || !replayed.Complete() || len(replayed.Receipts()) != len(first.Receipts()) {
		t.Fatal("native migration replay did not preserve installation", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("service-account authority transaction failed", err)
	}
	defer tx.Rollback(ctx)
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(tenant), PolicyNamespace: "oauth-workloads", SubjectID: "si09-worker"}
	if err := scope.Validate(); err != nil {
		t.Fatal("service-account authority scope configuration failed", err)
	}
	if _, err := authority.InitializeAuthority(ctx, tx, scope, time.Second); err != nil {
		t.Fatal("real service-account authority bootstrap failed", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("real service-account authority bootstrap commit failed", err)
	}
}

// These adapt immutable upstream migration artifacts, never domain authority.
type migrationHistory []migrations.Migration

func (h migrationHistory) Load(ctx context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), h...), ctx.Err()
}

type migrationFiles struct{ files fs.FS }

func (f migrationFiles) ReadDir(ctx context.Context, root string, limits migrations.SourceDirectoryLimits) ([]migrations.SourceEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(f.files, root)
	if err != nil {
		return nil, err
	}
	if len(entries) > limits.MaxEntries {
		return nil, migrations.ErrSourceLimit
	}
	result := make([]migrations.SourceEntry, 0, len(entries))
	total := 0
	for _, entry := range entries {
		name := entry.Name()
		if len(name) > limits.MaxNameBytes || len(name) > limits.MaxTotalNameBytes-total {
			return nil, migrations.ErrSourceLimit
		}
		total += len(name)
		result = append(result, migrations.SourceEntry{Name: name, Directory: entry.IsDir()})
	}
	return result, ctx.Err()
}

func (f migrationFiles) ReadFile(ctx context.Context, name string, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := f.files.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	wire, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(wire) > limit {
		return nil, migrations.ErrSourceLimit
	}
	return wire, ctx.Err()
}

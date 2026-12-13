//go:build integration

package oauthpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// TestNativeMembershipSidecarPointQueryPlans measures only the two new native
// sidecar statements. The real authenticated flow remains a separate test.
func TestNativeMembershipSidecarPointQueryPlans(t *testing.T) {
	ctx, db := privacyConsentPlanDatabase(t)
	const name = "native_membership_plan"
	schema := pgx.Identifier{name}.Sanitize()
	base := MigrationSource{Schema: name, Version: 1}
	signing := SigningMigrationSource{Base: base, Schema: name, Version: 2}
	access := SessionAccessMigrationSource{Base: signing, Schema: name, Version: 3}
	source := SessionAccessMembershipMigrationSource{Base: access, Schema: name, Version: 4}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := db.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install actual sidecar and FK owner migrations", err)
		}
	}
	// These are native-shaped storage fixtures, never signed/authenticated
	// credentials. Payload bytes affect heap width but establish no authority.
	if _, err := db.Exec(ctx, `SET statement_timeout='10s'; SET lock_timeout='1s';
INSERT INTO native_membership_plan.signing_keys(kid,slot,public_key,state,last_expiry,published_at)
VALUES('plan-signing-key',1,'{}','published','2027-01-01','2026-01-01');
INSERT INTO native_membership_plan.grants
 (grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version)
SELECT translate(rtrim(encode(decode(md5('grant:'||g::text),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN g<=22000 THEN 'plan-tenant-dense' ELSE 'plan-tenant-sparse' END,
 lpad((g%4000)::text,26,'0'),'plan-public-web',1,decode(repeat('01',32),'hex'),
 jsonb_build_array(jsonb_build_object('storage_fixture',repeat('x',512))),
 '["identity:read","profile:read"]','https://resource.example',
 CASE WHEN g%5=0 THEN 'revoked' ELSE 'active' END,'2026-01-01','2027-01-01',g%5+1
FROM generate_series(1,24004) g;
INSERT INTO native_membership_plan.session_access_issuances(grant_id,digest_version,digest,kid)
SELECT grant_id,1,decode(md5('issuance:'||grant_id)||md5('commitment:'||grant_id),'hex'),'plan-signing-key'
FROM native_membership_plan.grants;
INSERT INTO native_membership_plan.session_access_memberships
 (grant_id,organization_id,organization_version,organization_credential_version,member_version,authorization_version)
SELECT translate(rtrim(encode(decode(md5('grant:'||g::text),'hex'),'base64'),'='),'+/','-_'),
 lpad((g%250)::text,26,'0'),g%500+1,g%3+1,g%9+1,g%11+1
FROM generate_series(1,24000) g;
ANALYZE native_membership_plan.grants;
ANALYZE native_membership_plan.session_access_issuances;
ANALYZE native_membership_plan.session_access_memberships;`); err != nil {
		t.Fatal("populate actual FK chain with native-width retained rows", err)
	}
	var grants, issuances, memberships, tenants, users, organizations, active, revoked int
	var averageGrantBytes, averageMembershipBytes float64
	if err := db.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM native_membership_plan.grants),
 (SELECT count(*) FROM native_membership_plan.session_access_issuances),
 (SELECT count(*) FROM native_membership_plan.session_access_memberships),
 count(DISTINCT tenant_id),count(DISTINCT user_id),count(*) FILTER(WHERE state='active'),count(*) FILTER(WHERE state='revoked'),
 avg(pg_column_size(g)),
 (SELECT count(DISTINCT organization_id) FROM native_membership_plan.session_access_memberships),
 (SELECT avg(pg_column_size(m)) FROM native_membership_plan.session_access_memberships m)
 FROM native_membership_plan.grants g`).Scan(&grants, &issuances, &memberships, &tenants, &users, &active, &revoked, &averageGrantBytes, &organizations, &averageMembershipBytes); err != nil || grants != 24004 || issuances != 24004 || memberships != 24000 || tenants != 2 || users != 4000 || organizations != 250 || active == 0 || revoked == 0 {
		t.Fatal("representative populated native point-query corpus is incomplete", err)
	}
	var engine, columns, indexes, constraints string
	if err := db.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(c.relname||'.'||a.attname||' '||format_type(a.atttypid,a.atttypmod),E'\n' ORDER BY c.relname,a.attnum)
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid
  WHERE n.nspname='native_membership_plan' AND c.relname IN ('grants','session_access_issuances','session_access_memberships') AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT string_agg(pg_get_indexdef(i.indexrelid)||' valid='||i.indisvalid::text||' ready='||i.indisready::text,E'\n' ORDER BY i.indexrelid)
  FROM pg_index i WHERE i.indrelid IN ('native_membership_plan.grants'::regclass,'native_membership_plan.session_access_issuances'::regclass,'native_membership_plan.session_access_memberships'::regclass)),
 (SELECT string_agg(conname||' '||pg_get_constraintdef(oid),E'\n' ORDER BY conname) FROM pg_constraint WHERE conrelid='native_membership_plan.session_access_memberships'::regclass)
 `).Scan(&engine, &columns, &indexes, &constraints); err != nil {
		t.Fatal("inspect actual engine, schema, valid indexes and FK/checks", err)
	}
	t.Logf("engine=%s grants=%d issuances=%d sidecars=%d tenants=%d users=%d organizations=%d active=%d revoked=%d avg_grant_bytes=%.1f avg_sidecar_bytes=%.1f\ncolumns:\n%s\nindexes:\n%s\nsidecar_constraints:\n%s", engine, grants, issuances, memberships, tenants, users, organizations, active, revoked, averageGrantBytes, averageMembershipBytes, columns, indexes, constraints)
	t.Log("New statements have no predecessor baseline. This measures incremental native point SELECT and same-Work-shaped one-row INSERT with real FK/unique/check constraints against 24k sidecars and 24004 grants/issuances. One discarded warmup and five warmed samples; no forced planner settings. Lookup uses actual pgx inferred OIDs and ExtendedQueryBuilder string formats. INSERT uses the pinned Work encoder's six string OID25/binary1 parameters, not inferred numeric encodings. Plans retain trigger work and root inclusive buffers once. Client latency includes encoding and one connection round trip, but excludes pool acquisition, coordinator admission/commit, signatures, current organization authority and full-journey work. Synthetic warm rows do not prove cold-cache, concurrency, churn, WAL durability or production distribution performance.")
	// Keep these byte-for-byte owner statement forms, changing only the schema.
	lookup := `SELECT organization_id,organization_version::text,
 organization_credential_version::text,member_version::text,authorization_version::text
 FROM ` + schema + `.session_access_memberships WHERE grant_id=$1`
	insert := `INSERT INTO ` + schema + `.session_access_memberships
	 (grant_id,organization_id,organization_version,organization_credential_version,member_version,authorization_version)
	 VALUES($1,$2,$3::numeric,$4::numeric,$5::numeric,$6::numeric)`
	grantID := func(ordinal int) string {
		t.Helper()
		var id string
		if err := db.QueryRow(ctx, `SELECT translate(rtrim(encode(decode(md5('grant:'||$1::int::text),'hex'),'base64'),'='),'+/','-_')`, int32(ordinal)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	exactID, lastID, emptyParentID := grantID(1), grantID(24000), grantID(24001)
	description, err := db.Prepare(ctx, "membership_point_select", lookup)
	if err != nil {
		t.Fatal("describe real native point SELECT", err)
	}
	var builder pgx.ExtendedQueryBuilder
	if err := builder.Build(db.TypeMap(), description, []any{exactID}); err != nil {
		t.Fatal(err)
	}
	t.Logf("SELECT exact_SQL=%s go_types=[string] inferred_param_oids=%v actual_param_formats=%v default_query_mode=%s", lookup, description.ParamOIDs, builder.ParamFormats, db.Config().DefaultQueryExecMode)
	if !slices.Equal(description.ParamOIDs, []uint32{pgtype.TextOID}) || !slices.Equal(builder.ParamFormats, []int16{pgtype.TextFormatCode}) {
		t.Fatal("native point SELECT changed its real string binding contract")
	}
	for _, test := range []struct {
		name, id string
		want     int
	}{
		{"exact-dense-tenant", exactID, 1}, {"exact-sparse-tenant", lastID, 1},
		{"existing-grant-without-sidecar", emptyParentID, 0}, {"missing-grant", "missing-native-plan-grant", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			for sample := 0; sample <= 5; sample++ {
				tx := nativeMembershipPlanTransaction(t, ctx, db)
				func() {
					defer nativeMembershipPlanRollback(t, tx)
					started := time.Now()
					rows, err := tx.Query(ctx, lookup, test.id)
					if err != nil {
						t.Fatal(err)
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([]string, error) {
						values := make([]string, 5)
						err := row.Scan(&values[0], &values[1], &values[2], &values[3], &values[4])
						return values, err
					})
					client := time.Since(started)
					if err != nil || len(selected) != test.want {
						t.Fatal("native exact lookup cardinality", len(selected), test.want, err)
					}
					if test.id == exactID && len(selected) == 1 && !slices.Equal(selected[0], []string{strings.Repeat("0", 25) + "1", "2", "2", "2", "2"}) {
						t.Fatal("point lookup changed original stored organization/epochs", selected)
					}
					plan := nativeMembershipPointPlan(t, ctx, tx, false, lookup, test.id)
					var indexed bool
					var inspect func(privacyConsentQueryPlan)
					inspect = func(node privacyConsentQueryPlan) {
						if node.Relation == "session_access_memberships" {
							work := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
							if strings.Contains(node.NodeType, "Seq Scan") || work > float64(test.want) {
								t.Errorf("point lookup examined unbounded membership rows: %s", plan.wire)
							}
							indexed = strings.Contains(node.IndexCondition, "grant_id") && node.Index != ""
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plan.node)
					if !indexed || plan.node.ActualRows*plan.node.ActualLoops != float64(test.want) {
						t.Fatal("native SELECT did not retain a grant-PK point plan", string(plan.wire))
					}
					if sample != 0 {
						t.Logf("sample=%d returned=%d client_query=%s planning_ms=%g execution_ms=%g root_shared_hit=%g root_shared_read=%g exact_json_plan=%s", sample, len(selected), client, plan.planning, plan.execution, plan.node.SharedHitBlocks, plan.node.SharedReadBlocks, plan.wire)
					}
				}()
			}
		})
	}
	insertArgs := []any{emptyParentID, strings.Repeat("0", 25) + "1", "7", "3", "5", "18446744073709551615"}
	t.Logf("INSERT exact_SQL=%s go_types=[%T %T %T %T %T %T] work_param_oids=[25 25 25 25 25 25] work_param_formats=[1 1 1 1 1 1] synthetic_epoch_bindings=[7 3 5 uint64_max]", insert, insertArgs[0], insertArgs[1], insertArgs[2], insertArgs[3], insertArgs[4], insertArgs[5])
	for sample := 0; sample <= 5; sample++ {
		tx := nativeMembershipPlanTransaction(t, ctx, db)
		func() {
			defer nativeMembershipPlanRollback(t, tx)
			started := time.Now()
			rows, err := privacyConsentPlanQuery(ctx, tx, insert, insertArgs...)
			if err != nil {
				t.Fatal(err)
			}
			rows.Close()
			client := time.Since(started)
			if err := rows.Err(); err != nil || rows.CommandTag().RowsAffected() != 1 {
				t.Fatal("native Work-shaped INSERT did not add exactly one row", err)
			}
			var maximum string
			if err := tx.QueryRow(ctx, `SELECT authorization_version::text FROM native_membership_plan.session_access_memberships WHERE grant_id=$1`, emptyParentID).Scan(&maximum); err != nil || maximum != insertArgs[5] {
				t.Fatal("native binary text-to-numeric binding lost uint64 epoch", err)
			}
			if sample != 0 {
				t.Logf("insert_sample=%d affected=1 client_insert_with_fk=%s", sample, client)
			}
		}()
		tx = nativeMembershipPlanTransaction(t, ctx, db)
		func() {
			defer nativeMembershipPlanRollback(t, tx)
			plan := nativeMembershipPointPlan(t, ctx, tx, true, insert, insertArgs...)
			if plan.triggers != 1 {
				t.Fatal("instrumented INSERT did not execute its one real issuance FK check", plan.triggers, string(plan.wire))
			}
			if sample != 0 {
				t.Logf("insert_plan_sample=%d planning_ms=%g execution_ms=%g fk_trigger_calls=%g root_shared_hit=%g root_shared_read=%g exact_json_plan=%s", sample, plan.planning, plan.execution, plan.triggers, plan.node.SharedHitBlocks, plan.node.SharedReadBlocks, plan.wire)
			}
		}()
	}
	for _, test := range []struct {
		name, state string
		change      func([]any)
	}{
		{"duplicate-grant", "23505", func(a []any) { a[0] = exactID }},
		{"missing-issuance", "23503", func(a []any) { a[0] = "missing-native-plan-grant" }},
		{"zero-original-epoch", "23514", func(a []any) { a[2] = "0" }},
		{"epoch-overflow", "23514", func(a []any) { a[5] = "18446744073709551616" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx := nativeMembershipPlanTransaction(t, ctx, db)
			defer nativeMembershipPlanRollback(t, tx)
			args := slices.Clone(insertArgs)
			test.change(args)
			rows, err := privacyConsentPlanQuery(ctx, tx, insert, args...)
			if err == nil {
				rows.Close()
				err = rows.Err()
			}
			var denied *pgconn.PgError
			if !errors.As(err, &denied) || denied.Code != test.state {
				t.Fatal("actual retained native constraint did not deny INSERT", test.state, err)
			}
			t.Logf("native_insert_constraint=%s SQLSTATE=%s; transaction rolled back", test.name, denied.Code)
		})
	}
	var finalCount int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM native_membership_plan.session_access_memberships`).Scan(&finalCount); err != nil || finalCount != 24000 {
		t.Fatal("measured INSERT/EXPLAIN/constraint trials escaped rollback", finalCount, err)
	}
}

func nativeMembershipPlanTransaction(t *testing.T, ctx context.Context, db *pgx.Conn) pgx.Tx {
	t.Helper()
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
		nativeMembershipPlanRollback(t, tx)
		t.Fatal(err)
	}
	return tx
}

func nativeMembershipPlanRollback(t *testing.T, tx pgx.Tx) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := tx.Rollback(ctx); err != nil {
		t.Error("rollback owned native membership point-plan sample", err)
	}
}

type nativeMembershipMeasuredPlan struct {
	node                          privacyConsentQueryPlan
	wire                          []byte
	planning, execution, triggers float64
}

func nativeMembershipPointPlan(t *testing.T, ctx context.Context, tx pgx.Tx, work bool, sql string, args ...any) nativeMembershipMeasuredPlan {
	t.Helper()
	var rows pgx.Rows
	var err error
	if work {
		rows, err = privacyConsentPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...)
	} else {
		rows, err = tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...)
	}
	if err != nil {
		t.Fatal("measure exact native membership point SQL", err)
	}
	wire, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) ([]byte, error) {
		var wire []byte
		err := row.Scan(&wire)
		return wire, err
	})
	if err != nil {
		t.Fatal(err)
	}
	var decoded []struct {
		Plan      privacyConsentQueryPlan
		Planning  float64 `json:"Planning Time"`
		Execution float64 `json:"Execution Time"`
		Triggers  []struct{ Calls float64 }
	}
	if err := json.Unmarshal(wire, &decoded); err != nil || len(decoded) != 1 {
		t.Fatal(fmt.Sprintf("invalid native plan count=%d", len(decoded)), err)
	}
	plan := nativeMembershipMeasuredPlan{node: decoded[0].Plan, wire: wire, planning: decoded[0].Planning, execution: decoded[0].Execution}
	for _, trigger := range decoded[0].Triggers {
		plan.triggers += trigger.Calls
	}
	return plan
}

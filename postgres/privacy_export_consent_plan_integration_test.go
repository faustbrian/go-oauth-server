//go:build integration

package oauthpostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestPrivacyConsentExportQueryPlan(t *testing.T) {
	ctx, db := privacyConsentPlanDatabase(t)
	source := ConsentExpiryMigrationSource{Base: ConsentMigrationSource{Base: MigrationSource{Schema: "privacy_consent_export_plan", Version: 1}, Schema: "privacy_consent_export_plan", Version: 2}, Schema: "privacy_consent_export_plan", Version: 3}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := db.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install actual consent-management and nullable-expiry storage", err)
		}
	}
	if _, err := db.Exec(ctx, `WITH corpus AS (
 SELECT CASE WHEN g<=19900 THEN 'plan-a' ELSE 'plan-b' END AS tenant_id,
        CASE WHEN g<=19000 OR g>19900 THEN 'dense'
             ELSE 'background-'||lpad((g%100)::text,3,'0') END AS user_id,
        CASE WHEN g>19900 THEN g-19900 ELSE g END AS ordinal
 FROM generate_series(1,20000) g
 UNION ALL
 SELECT 'plan-a',user_id,g
 FROM (VALUES ('boundary',255),('sparse',3),('native-time',3)) u(user_id,n)
 CROSS JOIN LATERAL generate_series(1,n) g
), selected AS (
 SELECT tenant_id,user_id,ordinal,
        translate(rtrim(encode(decode(md5(tenant_id||':'||user_id||':'||(20001-ordinal)::text),'hex'),'base64'),'='),'+/','-_') AS consent_id,
        CASE WHEN user_id='native-time' THEN
          CASE ordinal WHEN 1 THEN '0001-01-01T00:00:00Z'::timestamptz
                       WHEN 2 THEN '1969-12-31T23:59:59.999999Z'::timestamptz
                       ELSE '9999-12-31T22:59:59.999999Z'::timestamptz END
             ELSE '2020-01-02T03:04:05.123456Z'::timestamptz END AS granted_at
 FROM corpus
)
INSERT INTO privacy_consent_export_plan.consents
 (consent_id,tenant_id,user_id,client_id,client_version,scopes,granted_at,version,state,generation,revoked_command,revoked_at,client_fingerprint,expires_at)
SELECT consent_id,tenant_id,user_id,'client-'||lpad(ordinal::text,6,'0'),1,
       '["email","openid","profile"]'::jsonb,granted_at,1,
       CASE WHEN ordinal%2=0 THEN 'revoked' ELSE 'active' END,1,
       CASE WHEN ordinal%2=0 THEN 'original-revocation' ELSE NULL END,
       CASE WHEN ordinal%2=0 THEN '2026-01-02T03:04:05Z'::timestamptz ELSE NULL END,
       decode(repeat('01',32),'hex'),
       CASE WHEN user_id='native-time' OR ordinal%3=0 THEN granted_at+interval '1 hour' ELSE NULL END
FROM selected;
ANALYZE privacy_consent_export_plan.consents`); err != nil {
		t.Fatal("seed retained native consent distribution across tenants, subjects, states and expiry", err)
	}
	var total, dense, boundary, sparse, foreign, states, legacy int
	var averageRowBytes float64
	if err := db.QueryRow(ctx, `SELECT count(*),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='dense'),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='boundary'),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='sparse'),
 count(*) FILTER (WHERE tenant_id='plan-b' AND user_id='dense'),
 count(DISTINCT state),count(*) FILTER(WHERE expires_at IS NULL),avg(pg_column_size(c))
 FROM privacy_consent_export_plan.consents c`).Scan(&total, &dense, &boundary, &sparse, &foreign, &states, &legacy, &averageRowBytes); err != nil || total != 20261 || dense != 19000 || boundary != 255 || sparse != 3 || foreign != 100 || states != 2 || legacy == 0 {
		t.Fatal("wrong retained native consent distribution", total, dense, boundary, sparse, foreign, states, legacy, err)
	}
	var engine, columns, indexes string
	if err := db.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(a.attname||' '||format_type(a.atttypid,a.atttypmod)||
   CASE WHEN a.attcollation=0 THEN '' ELSE ' COLLATE '||a.attcollation::regcollation::text END,
   E'\n' ORDER BY a.attnum)
  FROM pg_attribute a WHERE a.attrelid='privacy_consent_export_plan.consents'::regclass
   AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT string_agg(pg_get_indexdef(i.indexrelid)||' valid='||i.indisvalid::text||
   ' ready='||i.indisready::text,E'\n' ORDER BY i.indexrelid)
  FROM pg_index i WHERE i.indrelid='privacy_consent_export_plan.consents'::regclass)`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal("inspect measured engine, native column types and indexes", err)
	}
	t.Logf("engine=%s; synthetic_consents=%d dense=%d boundary=%d sparse=%d foreign_same_subject=%d states=%d retained_NULL_expiry=%d background_users=100 background_rows=900 average_row_bytes=%.1f; columns:\n%s\nindexes:\n%s", engine, total, dense, boundary, sparse, foreign, states, legacy, averageRowBytes, columns, indexes)
	t.Log("New query has no predecessor baseline. This measures the incremental complete-subject SELECT against actual installed migration storage, native Work binary text/text/int4 OIDs, and normal planner statistics. SQL orders the original subject/client primary key and limits 256 rows; canonical consent-ID ordering occurs only after complete-result overflow rejection in Go. Both retained states, historical NULL expiry and actual expiry are included. Non-ISO DateStyle/non-UTC timezone exercise exact epoch microseconds. One discarded warmup and three warmed client/EXPLAIN samples. Subject-frontier query, pool acquisition, native Work/coordinator, row encoding and encrypted fragment staging are excluded. Synthetic native rows do not prove cold-cache, concurrency, churn or production-distribution performance.")
	query := privacyConsentExportSQL(`"privacy_consent_export_plan"`)
	for _, test := range []struct {
		name, tenant, user string
		want               int
	}{
		{"dense-overflow-sentinel", "plan-a", "dense", privacyConsentExportMaxRows + 1},
		{"exact-export-cap", "plan-a", "boundary", privacyConsentExportMaxRows},
		{"sparse-all-states-and-expiry", "plan-a", "sparse", 3},
		{"timestamp-range-and-before-epoch", "plan-a", "native-time", 3},
		{"same-subject-foreign-tenant", "plan-b", "dense", 100},
		{"missing-subject", "plan-a", "absent", 0},
		{"missing-tenant", "absent", "dense", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			bindings := []any{test.tenant, test.user, int32(privacyConsentExportMaxRows + 1)}
			t.Logf("SQL=%s; native_go_types=[%T %T %T]; synthetic_bindings=[tenant=%s user=%s limit=%d]; expected_returned=%d", query, bindings[0], bindings[1], bindings[2], test.tenant, test.user, bindings[2], test.want)
			for sample := 0; sample <= 3; sample++ {
				tx, err := db.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer func() {
						cleanup, stop := context.WithTimeout(context.Background(), time.Second)
						defer stop()
						if err := tx.Rollback(cleanup); err != nil {
							t.Error("rollback bounded consent plan sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'; SET LOCAL TIME ZONE 'Pacific/Honolulu'; SET LOCAL DateStyle='SQL, DMY'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows, err := privacyConsentPlanQuery(ctx, tx, query, bindings...)
					if err != nil {
						t.Fatal("execute exact consent export SQL", err)
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (privacyConsentExportRow, error) {
						var selected privacyConsentExportRow
						var grantedAt int64
						var expiresAt *int64
						err := row.Scan(&selected.id, &selected.clientID, &selected.scopesJSON, &grantedAt, &expiresAt)
						selected.grantedAt = time.UnixMicro(grantedAt).UTC()
						if expiresAt != nil {
							at := time.UnixMicro(*expiresAt).UTC()
							selected.expiresAt = &at
						}
						return selected, err
					})
					clientQuery := time.Since(started)
					if err != nil || len(selected) != test.want {
						t.Fatal("incorrect complete subject cardinality", len(selected), test.want, err)
					}
					for i, row := range selected {
						createdAt := time.Date(2020, 1, 2, 3, 4, 5, 123456000, time.UTC)
						wantExpiry := (i+1)%3 == 0
						if test.user == "native-time" {
							createdAt = []time.Time{time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), time.UnixMicro(-1).UTC(), time.Date(9999, 12, 31, 22, 59, 59, 999999000, time.UTC)}[i]
							wantExpiry = true
						}
						if row.clientID != fmt.Sprintf("client-%06d", i+1) || row.scopesJSON != `["email", "openid", "profile"]` || !row.grantedAt.Equal(createdAt) || (row.expiresAt != nil) != wantExpiry {
							t.Fatal("native metadata projection, nullability or client primary-key ordering changed")
						}
						if row.expiresAt != nil && !row.expiresAt.Equal(createdAt.Add(time.Hour)) {
							t.Fatal("native expiry timestamp lost exact microseconds")
						}
					}
					if test.want <= privacyConsentExportMaxRows {
						encoded, err := encodePrivacyConsentExportRows(selected)
						if err != nil {
							t.Fatal("actual timestamp extraction is incompatible with row encoding", err)
						}
						var projected []struct{ ID string }
						if len(selected) > 0 && (json.Unmarshal(encoded, &projected) != nil || !slices.IsSortedFunc(projected, func(a, b struct{ ID string }) int { return strings.Compare(a.ID, b.ID) })) {
							t.Fatal("complete client-ordered result did not become canonical consent-ID order")
						}
					}
					started = time.Now()
					explained, err := privacyConsentPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, bindings...)
					if err != nil {
						t.Fatal("measure consent export SQL with native Work bindings", err)
					}
					wire, err := pgx.CollectExactlyOneRow(explained, func(row pgx.CollectableRow) ([]byte, error) {
						var wire []byte
						err := row.Scan(&wire)
						return wire, err
					})
					if err != nil {
						t.Fatal("read exact consent export plan", err)
					}
					clientExplain := time.Since(started)
					var plans []struct {
						Plan          privacyConsentQueryPlan
						PlanningTime  float64 `json:"Planning Time"`
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode consent export plan", err)
					}
					plan := plans[0]
					if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(test.want) {
						t.Fatal("instrumented query returned another cardinality")
					}
					var scopedIndex bool
					var examined float64
					var inspect func(privacyConsentQueryPlan)
					inspect = func(node privacyConsentQueryPlan) {
						if strings.Contains(node.NodeType, "Sort") {
							t.Errorf("native subject/client order required SQL sort: %s", wire)
						}
						if node.Relation == "consents" && strings.Contains(node.NodeType, "Scan") {
							work := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
							examined += work
							if strings.Contains(node.NodeType, "Seq Scan") || work > float64(test.want) {
								t.Errorf("export scanned outside the finite subject range: type=%s examined=%g returned=%d", node.NodeType, work, test.want)
							}
							if node.Index != "" && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "user_id") {
								scopedIndex = true
							}
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plan.Plan)
					if !scopedIndex {
						t.Errorf("missing indexed access constrained by tenant and subject: %s", wire)
					}
					if sample != 0 {
						t.Logf("warm_sample=%d returned=%d examined_consent_rows=%g planning_ms=%g execution_ms=%g client_query=%s client_explain=%s root_shared_hit=%g root_shared_read=%g; buffers are inclusive and counted only at root", sample, len(selected), examined, plan.PlanningTime, plan.ExecutionTime, clientQuery, clientExplain, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks)
						t.Logf("warm_sample=%d exact_json_plan=%s", sample, wire)
					}
				}()
			}
		})
	}
}

type privacyConsentQueryPlan struct {
	NodeType         string                    `json:"Node Type"`
	Relation         string                    `json:"Relation Name"`
	Index            string                    `json:"Index Name"`
	IndexCondition   string                    `json:"Index Cond"`
	ActualRows       float64                   `json:"Actual Rows"`
	ActualLoops      float64                   `json:"Actual Loops"`
	RemovedFilter    float64                   `json:"Rows Removed by Filter"`
	RemovedRecheck   float64                   `json:"Rows Removed by Index Recheck"`
	SharedHitBlocks  float64                   `json:"Shared Hit Blocks"`
	SharedReadBlocks float64                   `json:"Shared Read Blocks"`
	Plans            []privacyConsentQueryPlan `json:"Plans"`
}

func privacyConsentPlanQuery(ctx context.Context, tx pgx.Tx, sql string, args ...any) (pgx.Rows, error) {
	codecs := pgtype.NewMap()
	values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
	for i, arg := range args {
		formats[i] = pgtype.BinaryFormatCode
		switch arg.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case int32:
			oids[i] = pgtype.Int4OID
		default:
			return nil, fmt.Errorf("unsupported consent export Work parameter type %T", arg)
		}
		encoded, err := codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			return nil, err
		}
		values[i] = encoded
	}
	return pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil)), nil
}

// This package-local fixture cannot share the external-package OAuth flow
// harness. It borrows only the exact explicitly supplied task-owned PG18 cluster
// and creates its own database; it never adopts or changes an existing database.
func privacyConsentPlanDatabase(t *testing.T) (context.Context, *pgx.Conn) {
	t.Helper()
	dsn, directory := os.Getenv("OAUTH_POSTGRES_TEST_DSN"), os.Getenv("OAUTH_POSTGRES_TEST_DATA_DIRECTORY")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Port == 0 || config.Database == "" || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		t.Fatal("explicit task-owned loopback PostgreSQL18 DSN and exact data directory required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("disposable PostgreSQL unavailable")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := admin.Close(cleanup); err != nil {
			t.Error("administrative connection cleanup failed", err)
		}
	})
	var actualDirectory string
	var version int
	if err := admin.QueryRow(ctx, `SELECT current_setting('data_directory'),current_setting('server_version_num')::integer`).Scan(&actualDirectory, &version); err != nil || actualDirectory != directory || version < 180000 || version >= 190000 {
		t.Fatal("fixture is not the exact borrowed task-owned PostgreSQL18 cluster")
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "oauth_consent_plan_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("create owned consent-plan database", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("owned consent-plan database cleanup failed", err)
		}
	})
	config.Database = name
	db, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("connect owned consent-plan database", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := db.Close(cleanup); err != nil {
			t.Error("owned consent-plan connection cleanup failed", err)
		}
	})
	return ctx, db
}

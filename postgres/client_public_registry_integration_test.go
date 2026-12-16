//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/jackc/pgx/v5"
)

func TestNativeCurrentPublicClientReadsInstalledRegistrationAndCurrentPolicy(t *testing.T) {
	f := passwordFixture(t)
	enableClientManagement(t, &f)
	installPublicClients(t, &f)
	service, err := oauthpostgres.NewService(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	store, err := oauthpostgres.NewStore(f.pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	var created []oauth.Client
	for _, public := range []bool{false, true} {
		label := "current-public-confidential"
		if public {
			label = "current-public-public"
		}
		request := clientCreateRequest(t, f, label)
		request.Public = public
		result, err := service.ClientCreate(f.ctx, request)
		if err != nil {
			t.Fatal("create actual native registration", err)
		}
		created = append(created, result.Client)
		got, err := store.CurrentPublicClient(f.ctx, result.Client.ID)
		if err != nil || got.ID != result.Client.ID || got.Public != public || got.Version != 1 || got.Owner != result.Client.Owner {
			t.Fatal("current native registration class", err)
		}
		got.Scopes[0] = "caller-mutation"
		again, err := store.CurrentPublicClient(f.ctx, result.Client.ID)
		if err != nil || again.Scopes[0] == "caller-mutation" {
			t.Fatal("read projection changed persisted registration", err)
		}
	}

	// This second legitimate configuration reads the same installed native
	// tables with a narrower current registration policy, not altered records.
	narrowed := f.oauth
	policy := *f.oauth.Protocol.ManagedClients
	policy.Scopes, err = oauth.NewScopeCatalog([]string{"identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	narrowed.Protocol.ManagedClients = &policy
	withheld, err := oauthpostgres.NewStore(f.pool, narrowed, f.keys)
	if err != nil {
		t.Fatal("construct policy-controlled alternate reader", err)
	}
	for _, client := range created {
		if got, err := withheld.CurrentPublicClient(f.ctx, client.ID); err != oauth.ErrInvalidClient || got.ID != "" {
			t.Fatal("policy-withheld native registration was not exact absence", err)
		}
		if got, err := withheld.CurrentClient(f.ctx, client.ID); err != oauth.ErrUnavailable || got.ID != "" {
			t.Fatal("existing credential-bearing registry classification changed", err)
		}
	}
	if got, err := store.CurrentPublicClient(f.ctx, f.oauth.Protocol.Clients[0].ID); err != oauth.ErrInvalidClient || got.ID != "" {
		t.Fatal("public native registry fell back to static client", err)
	}
	if got, err := store.CurrentPublicClient(f.ctx, "managed.abcdefghijklmnopqrstuw"); err != oauth.ErrInvalidClient || got.ID != "" {
		t.Fatal("absent native registration disclosed metadata", err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if got, err := store.CurrentPublicClient(ctx, created[0].ID); !errors.Is(err, context.Canceled) || got.ID != "" {
		t.Fatal("native public read lost cancellation", err)
	}

	measureCurrentPublicClientPointRead(t, f, created[0].ID)
	for i, client := range created {
		label := []string{"current-public-delete-confidential", "current-public-delete-public"}[i]
		remove := clientCreateRequest(t, f, label)
		remove.ClientID, remove.Version = client.ID, client.Version
		remove.Redirects, remove.Scopes = nil, nil
		if _, err := service.ClientDelete(f.ctx, remove); err != nil {
			t.Fatal("supported terminal owner deletion", err)
		}
		if got, err := store.CurrentPublicClient(f.ctx, client.ID); err != oauth.ErrInvalidClient || got.ID != "" {
			t.Fatal("deleted native registration disclosed metadata", err)
		}
	}
}

func measureCurrentPublicClientPointRead(t *testing.T, f authenticatedPasswordFixture, id string) {
	t.Helper()
	query := `SELECT registration,state,version::text FROM "oauth_store".managed_clients WHERE client_id=$1 AND issuer=$2 AND environment=$3 AND platform_owner=$4 AND tenant_id=$5`
	args := []any{id, f.oauth.Protocol.Issuer.String(), f.oauth.Protocol.Environment, f.oauth.Protocol.ManagedClients.Owner.PlatformID(), string(f.oauth.Protocol.ManagedClients.TenantID)}
	conn, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	description, err := conn.Conn().Prepare(f.ctx, "", query)
	if err != nil {
		t.Fatal("describe actual PostgreSQL text bindings", err)
	}
	for _, oid := range description.ParamOIDs {
		if oid != 25 {
			t.Fatal("point read binding acquired a non-text cast", oid)
		}
	}
	var engine, columns, indexes string
	var count int
	if err := conn.QueryRow(f.ctx, `SELECT version(),(SELECT count(*) FROM oauth_store.managed_clients),(SELECT string_agg(attname||' '||format_type(atttypid,atttypmod),E'\n' ORDER BY attnum) FROM pg_attribute WHERE attrelid='oauth_store.managed_clients'::regclass AND attnum>0 AND NOT attisdropped),(SELECT string_agg(pg_get_indexdef(indexrelid),E'\n') FROM pg_index WHERE indrelid='oauth_store.managed_clients'::regclass AND indisvalid AND indisready)`).Scan(&engine, &count, &columns, &indexes); err != nil {
		t.Fatal("inspect actual installed registry and indexes", err)
	}
	t.Logf("new independent metadata-only point SELECT; engine=%s; installed_native_rows=%d; columns=%s; indexes=%s; SQL=%s; Go bindings=[%T %T %T %T %T]; PostgreSQL OIDs=%v", engine, count, columns, indexes, query, args[0], args[1], args[2], args[3], args[4], description.ParamOIDs)
	for _, present := range []bool{true, false} {
		wantRows := float64(1)
		if !present {
			args[0] = "managed.abcdefghijklmnopqrstuw"
			wantRows = 0
		}
		for sample := 0; sample < 4; sample++ {
			started := time.Now()
			var wire []byte
			var state, version string
			err := conn.QueryRow(f.ctx, query, args...).Scan(&wire, &state, &version)
			if wantRows == 1 && (err != nil || state != "active" || version != "1") || wantRows == 0 && !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("measure actual native point result", err)
			}
			elapsed := time.Since(started)
			var raw []byte
			if err := conn.QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&raw); err != nil {
				t.Fatal("measure actual native point access plan", err)
			}
			var plans []struct {
				Plan struct {
					NodeType   string  `json:"Node Type"`
					IndexName  string  `json:"Index Name"`
					ActualRows float64 `json:"Actual Rows"`
					Loops      float64 `json:"Actual Loops"`
				} `json:"Plan"`
			}
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || plans[0].Plan.ActualRows != wantRows || plans[0].Plan.Loops != 1 {
				t.Fatal("point access returned unbounded or unrecognized plan", err)
			}
			if plans[0].Plan.NodeType != "Index Scan" || plans[0].Plan.IndexName != "managed_clients_pkey" {
				t.Fatal("normal point plan did not use installed unique client index", plans[0].Plan.NodeType, plans[0].Plan.IndexName)
			}
			if sample > 0 {
				t.Logf("warm sample=%d matched=%v client_elapsed=%s actual_plan=%s", sample, present, elapsed, raw)
			}
		}
	}
	t.Log("Each match/no-match case discards one warmup and measures three warm serial samples with the unchanged normal planner and existing global unique client ID index. The point predicate can visit at most one native row regardless of tenant skew. This small legitimate fixture proves the installed access path, binding compatibility and bounded point work, not production-scale latency, cold-cache IO or concurrent throughput.")
}

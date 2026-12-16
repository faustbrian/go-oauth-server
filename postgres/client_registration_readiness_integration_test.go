//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"errors"
	"maps"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	database "github.com/faustbrian/go-postgres"
)

func registrationReadinessPool(t *testing.T, f authenticatedPasswordFixture) *database.Pool {
	t.Helper()
	original := f.pool.Raw().Config().ConnConfig
	pool, err := database.Connect(f.ctx, database.Config{DSN: original.ConnString(), MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = original.Database
		config.ConnConfig.RuntimeParams = maps.Clone(original.RuntimeParams)
		config.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
		return nil
	}})
	if err != nil {
		t.Fatal("read-only registration readiness pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("read-only registration pool cleanup", err)
		}
	})
	var readOnly string
	if err := pool.Raw().QueryRow(f.ctx, "SHOW transaction_read_only").Scan(&readOnly); err != nil || readOnly != "on" {
		t.Fatal("readiness fixture did not prohibit writes", err)
	}
	return pool
}

func registrationReadinessSnapshot(t *testing.T, f authenticatedPasswordFixture) string {
	t.Helper()
	var digest string
	// This snapshot includes every token row/column and its row-version identity
	// without returning credential-shaped data to diagnostics.
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT md5(COALESCE(jsonb_agg(to_jsonb(t) || jsonb_build_object('xmin',t.xmin::text) ORDER BY digest)::text,'')) FROM oauth_store.initial_registration_tokens AS t`).Scan(&digest); err != nil {
		t.Fatal("token-state snapshot", err)
	}
	return digest
}

func TestNativeDynamicRegistrationReadinessReadOnlyBeforeAndAfterConsumption(t *testing.T) {
	for _, confidential := range []bool{false, true} {
		t.Run(map[bool]string{false: "public", true: "confidential"}[confidential], func(t *testing.T) {
			f, writer, request := nativeRegistrationClassFixture(t, confidential)
			pool := registrationReadinessPool(t, f)
			check, err := oauthpostgres.NewStore(pool, f.oauth, f.keys)
			if err != nil {
				t.Fatal(err)
			}
			before := registrationReadinessSnapshot(t, f)
			for range 2 {
				if err := check.CheckDynamicRegistrationReadiness(f.ctx, request.InitialAccessToken); err != nil {
					t.Fatal("provisioned exact token not ready through read-only storage", err)
				}
			}
			if registrationReadinessSnapshot(t, f) != before {
				t.Fatal("readiness changed provisioned token state")
			}
			requireRegistrationCounts(t, f, 0, 0)
			created, err := writer.DynamicRegister(f.ctx, request)
			if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("genuine native registration did not consume configured token", err)
			}
			consumed := registrationReadinessSnapshot(t, f)
			restarted, err := oauthpostgres.NewStore(pool, f.oauth, f.keys)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := restarted.CheckDynamicRegistrationReadiness(f.ctx, request.InitialAccessToken); err != nil {
					t.Fatal("consumption made the configured issuer unhealthy", err)
				}
				if _, err := writer.DynamicRegister(f.ctx, request); !errors.Is(err, oauth.ErrAccessDenied) {
					t.Fatal("readiness re-enabled consumed initial token", err)
				}
			}
			if registrationReadinessSnapshot(t, f) != consumed {
				t.Fatal("readiness or denied replay altered original consumed custody")
			}
			requireRegistrationCounts(t, f, 1, 1)
		})
	}
}

func TestNativeDynamicRegistrationReadinessRejectsAbsentMalformedAndWrongProfile(t *testing.T) {
	f, _, request := nativeRegistrationFixture(t)
	pool := registrationReadinessPool(t, f)
	check, err := oauthpostgres.NewStore(pool, f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	unknownWire, err := unknown.Reveal()
	if err != nil {
		t.Fatal("unknown-token test custody")
	}
	before := registrationReadinessSnapshot(t, f)
	for _, wire := range []string{"", "malformed", unknownWire} {
		if err := check.CheckDynamicRegistrationReadiness(f.ctx, wire); !errors.Is(err, oauth.ErrAccessDenied) {
			t.Fatal("absent or malformed initial authority acquired readiness", err)
		}
	}
	config := f.oauth
	managed := *config.Protocol.ManagedClients
	managed.DynamicRegistration = nil
	config.Protocol.ManagedClients = &managed
	disabled, err := oauthpostgres.NewStore(pool, config, f.keys)
	if err != nil {
		t.Fatal("unselected registration profile", err)
	}
	if err := disabled.CheckDynamicRegistrationReadiness(f.ctx, request.InitialAccessToken); !errors.Is(err, oauth.ErrAccessDenied) {
		t.Fatal("unselected registration profile acquired readiness", err)
	}
	if registrationReadinessSnapshot(t, f) != before {
		t.Fatal("denied readiness provisioned or changed custody")
	}
	requireRegistrationCounts(t, f, 0, 0)
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if err := check.CheckDynamicRegistrationReadiness(ctx, request.InitialAccessToken); !errors.Is(err, context.Canceled) {
		t.Fatal("readiness did not preserve cancellation", err)
	}
	if err := check.CheckDynamicRegistrationReadiness(nil, request.InitialAccessToken); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("readiness accepted missing context", err)
	}
	var absent *oauthpostgres.Store
	if err := absent.CheckDynamicRegistrationReadiness(f.ctx, request.InitialAccessToken); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("nil store accepted readiness", err)
	}
}

func TestNativeDynamicRegistrationReadinessRequiresExactStoredBindingAndDatabaseExpiry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change string
	}{
		{"issuer", `UPDATE oauth_store.initial_registration_tokens SET issuer='https://other.example'`},
		{"environment", `UPDATE oauth_store.initial_registration_tokens SET environment=environment || '-other'`},
		{"owner", `UPDATE oauth_store.initial_registration_tokens SET platform_owner='other-platform'`},
		{"tenant", `UPDATE oauth_store.initial_registration_tokens SET tenant_id='other-tenant'`},
		{"audience", `UPDATE oauth_store.initial_registration_tokens SET audience='https://other.example/oauth2/register'`},
		{"version", `UPDATE oauth_store.initial_registration_tokens SET policy_version=policy_version+1`},
		{"policy digest", `UPDATE oauth_store.initial_registration_tokens SET policy_digest=decode(repeat('00',32),'hex')`},
		{"database expiry", `UPDATE oauth_store.initial_registration_tokens SET expires_at=created_at+interval '1 microsecond'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, request := nativeRegistrationFixture(t)
			check, err := oauthpostgres.NewStore(registrationReadinessPool(t, f), f.oauth, f.keys)
			if err != nil {
				t.Fatal(err)
			}
			// Mutate only this isolated fixture's token to distinguish every
			// native binding predicate; readiness itself remains read-only.
			if _, err := f.pool.Raw().Exec(f.ctx, tc.change); err != nil {
				t.Fatal("controlled native-row mismatch", err)
			}
			before := registrationReadinessSnapshot(t, f)
			if err := check.CheckDynamicRegistrationReadiness(f.ctx, request.InitialAccessToken); !errors.Is(err, oauth.ErrAccessDenied) {
				t.Fatal("mismatched or database-expired authority acquired readiness", err)
			}
			if registrationReadinessSnapshot(t, f) != before {
				t.Fatal("readiness rewrote mismatched custody")
			}
			requireRegistrationCounts(t, f, 0, 0)
		})
	}
}

func TestNativeDynamicRegistrationReadinessStorageFailureIsUnavailable(t *testing.T) {
	f, _, request := nativeRegistrationFixture(t)
	check, err := oauthpostgres.NewStore(registrationReadinessPool(t, f), f.oauth, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE oauth_store.initial_registration_tokens RENAME TO unavailable_registration_tokens`); err != nil {
		t.Fatal(err)
	}
	if err := check.CheckDynamicRegistrationReadiness(f.ctx, request.InitialAccessToken); !errors.Is(err, oauth.ErrUnavailable) {
		t.Fatal("readiness disguised storage outage as invalid custody", err)
	}
}

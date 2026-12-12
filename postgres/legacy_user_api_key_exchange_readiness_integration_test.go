//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	database "github.com/faustbrian/go-postgres"
)

func legacyReadinessReadOnlyPool(t *testing.T, h apiKeyNativeExchange) *database.Pool {
	t.Helper()
	original := h.f.pool.Raw().Config().ConnConfig
	pool, err := database.Connect(h.f.ctx, database.Config{DSN: original.ConnString(), MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = original.Database
		config.ConnConfig.RuntimeParams = maps.Clone(original.RuntimeParams)
		config.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
		return nil
	}})
	if err != nil {
		t.Fatal("read-only native readiness pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("read-only readiness pool cleanup", err)
		}
	})
	return pool
}

func TestNativeLegacyUserAPIKeyExchangeClientReadinessRequiresExplicitBootstrap(t *testing.T) {
	h := legacyAPIKeyExchangeFixture(t)
	readOnly := legacyReadinessReadOnlyPool(t, h)
	config := h.f.oauth
	source := *config.APIKeyExchange
	source.ClientPolicyNamespace = "m33-legacy-readiness-client-epochs"
	config.APIKeyExchange = &source
	store, err := oauthpostgres.NewStore(h.f.pool, config, h.f.keys)
	if err != nil {
		t.Fatal("selected legacy keyed owner with absent client epoch", err)
	}
	check, err := oauthpostgres.NewStore(readOnly, config, h.f.keys)
	if err != nil {
		t.Fatal("read-only selected legacy keyed owner", err)
	}
	if !check.LegacyUserAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("fixture did not select real native keyed custody")
	}
	for range 2 {
		if err := check.CheckLegacyUserAPIKeyExchangeClient(h.f.ctx, h.client.ID); !errors.Is(err, oauth.ErrAccessDenied) {
			t.Fatal("readiness must deny without bootstrapping the absent native epoch", err)
		}
	}
	var count int
	if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT count(*) FROM authorization_subject_authorities WHERE tenant_id=$1 AND policy_namespace=$2`, string(source.TenantID), source.ClientPolicyNamespace).Scan(&count); err != nil || count != 0 {
		t.Fatal("readiness initialized native authority", err)
	}
	bootstrap := oauth.IntrospectRequest{ClientID: h.client.ID, ClientAuthentication: h.basic}
	wrong := bootstrap
	unregistered, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	wrongWire, err := unregistered.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	wrong.ClientAuthentication = confidentialBasic(t, h.client.ID, wrongWire)
	if err := store.BootstrapAPIKeyExchangeClient(h.f.ctx, wrong); !errors.Is(err, oauth.ErrInvalidClient) {
		t.Fatal("bootstrap did not require the real configured Basic client", err)
	}
	if err := check.CheckLegacyUserAPIKeyExchangeClient(h.f.ctx, h.client.ID); !errors.Is(err, oauth.ErrAccessDenied) {
		t.Fatal("failed client authentication created readiness authority", err)
	}
	for range 2 {
		if err := store.BootstrapAPIKeyExchangeClient(h.f.ctx, bootstrap); err != nil {
			t.Fatal("explicit genuine Basic client bootstrap or idempotent retry", err)
		}
		if err := check.CheckLegacyUserAPIKeyExchangeClient(h.f.ctx, h.client.ID); err != nil {
			t.Fatal("bootstrapped legacy client was not ready through a read-only pool", err)
		}
	}
	if err := check.CheckLegacyUserAPIKeyExchangeClient(h.f.ctx, "unknown-client"); !errors.Is(err, oauth.ErrInvalidClient) {
		t.Fatal("unknown client acquired readiness", err)
	}
	if err := check.CheckLegacyUserAPIKeyExchangeClient(h.f.ctx, h.f.oauth.Protocol.Clients[0].ID); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("non-exchange public client acquired legacy readiness", err)
	}
	if err := check.CheckModernUserAPIKeyExchangeClient(h.f.ctx, h.client.ID); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("legacy profile fell back through modern USER readiness", err)
	}
	if err := check.CheckModernOrganizationAPIKeyExchangeClient(h.f.ctx, h.client.ID); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("legacy USER profile entered organization readiness", err)
	}

	var subject string
	if err := h.f.pool.Raw().QueryRow(h.f.ctx, `SELECT subject_id FROM authorization_subject_authorities WHERE tenant_id=$1 AND policy_namespace=$2`, string(source.TenantID), source.ClientPolicyNamespace).Scan(&subject); err != nil {
		t.Fatal("explicitly bootstrapped native epoch", err)
	}
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(source.TenantID), PolicyNamespace: source.ClientPolicyNamespace, SubjectID: authorization.SubjectID(subject)}
	tx, err := h.f.pool.Raw().Begin(h.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(h.f.ctx)
	if _, err := authority.AdvanceAuthority(h.f.ctx, tx, scope, 1, time.Second); err != nil {
		t.Fatal("native client authority withdrawal", err)
	}
	if err := tx.Commit(h.f.ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := check.CheckLegacyUserAPIKeyExchangeClient(h.f.ctx, h.client.ID); !errors.Is(err, oauth.ErrAccessDenied) {
			t.Fatal("withdrawn client epoch retained readiness", err)
		}
		if err := store.BootstrapAPIKeyExchangeClient(h.f.ctx, bootstrap); !errors.Is(err, oauth.ErrAccessDenied) {
			t.Fatal("bootstrap retry reset a withdrawn epoch", err)
		}
	}
	current, err := authority.NewAuthorityStore(h.f.pool.Raw(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if epoch, err := current.Get(h.f.ctx, scope); err != nil || epoch.Version != 2 {
		t.Fatal("readiness or bootstrap retry changed the withdrawn epoch", err)
	}
	ctx, cancel := context.WithCancel(h.f.ctx)
	cancel()
	if err := check.CheckLegacyUserAPIKeyExchangeClient(ctx, h.client.ID); !errors.Is(err, context.Canceled) {
		t.Fatal("native readiness did not preserve caller cancellation", err)
	}
}

func TestNativeLegacyUserAPIKeyExchangeClientReadinessRejectsModernAndOrganization(t *testing.T) {
	t.Run("modern-user", func(t *testing.T) {
		h := apiKeyExchangeFixture(t)
		store, err := oauthpostgres.NewStore(legacyReadinessReadOnlyPool(t, h), h.f.oauth, h.f.keys)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.CheckLegacyUserAPIKeyExchangeClient(h.f.ctx, h.client.ID); !errors.Is(err, oauth.ErrInvalidRequest) {
			t.Fatal("modern USER source entered legacy readiness", err)
		}
		if err := store.CheckModernUserAPIKeyExchangeClient(h.f.ctx, h.client.ID); err != nil {
			t.Fatal("legacy readiness rejection changed modern USER readiness", err)
		}
	})
	t.Run("organization", func(t *testing.T) {
		f := organizationAPIKeyExchangeFixture(t)
		store, err := oauthpostgres.NewOrganizationAPIKeyExchangeStore(legacyReadinessReadOnlyPool(t, f.h), f.h.f.oauth, f.h.f.keys, f.profile)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.CheckLegacyUserAPIKeyExchangeClient(f.h.f.ctx, f.h.client.ID); !errors.Is(err, oauth.ErrInvalidRequest) {
			t.Fatal("organization source entered legacy USER readiness", err)
		}
		if err := store.CheckModernOrganizationAPIKeyExchangeClient(f.h.f.ctx, f.h.client.ID); err != nil {
			t.Fatal("legacy readiness rejection changed organization readiness", err)
		}
	})
}

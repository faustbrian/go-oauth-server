//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"errors"
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func TestNativeModernUserAPIKeyExchangeClientReadinessRequiresExplicitBootstrap(t *testing.T) {
	h := apiKeyExchangeFixture(t)
	if err := h.store.CheckModernUserAPIKeyExchangeClient(h.f.ctx, h.client.ID); err != nil {
		t.Fatal("explicitly bootstrapped modern USER exchange client was not ready", err)
	}

	config := h.f.oauth
	source := *config.APIKeyExchange
	source.ClientPolicyNamespace = "m33-readiness-client-epochs"
	config.APIKeyExchange = &source
	store, err := oauthpostgres.NewStore(h.f.pool, config, h.f.keys)
	if err != nil {
		t.Fatal("modern USER store with independent uninitialized client epoch", err)
	}
	for range 2 {
		if err := store.CheckModernUserAPIKeyExchangeClient(h.f.ctx, h.client.ID); !errors.Is(err, oauth.ErrAccessDenied) {
			t.Fatal("readiness must deny without initializing the missing native client epoch", err)
		}
	}
	if err := store.BootstrapAPIKeyExchangeClient(h.f.ctx, oauth.IntrospectRequest{ClientID: h.client.ID, ClientAuthentication: h.basic}); err != nil {
		t.Fatal("legitimate explicit client bootstrap", err)
	}
	if err := store.CheckModernUserAPIKeyExchangeClient(h.f.ctx, h.client.ID); err != nil {
		t.Fatal("modern USER exchange client did not become ready after explicit bootstrap", err)
	}

	ctx, cancel := context.WithCancel(h.f.ctx)
	cancel()
	if err := store.CheckModernUserAPIKeyExchangeClient(ctx, h.client.ID); !errors.Is(err, context.Canceled) {
		t.Fatal("readiness did not preserve caller cancellation", err)
	}
}

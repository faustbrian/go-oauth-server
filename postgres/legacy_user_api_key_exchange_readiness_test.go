package oauthpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func TestLegacyUserAPIKeyExchangeClientReadinessSelectionAndContext(t *testing.T) {
	var absent *Store
	if err := absent.CheckLegacyUserAPIKeyExchangeClient(context.Background(), "client"); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("nil store accepted readiness", err)
	}
	s, _, _, _ := legacyKeyedUnitFixture(t)
	if err := s.CheckLegacyUserAPIKeyExchangeClient(nil, "client"); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("nil context accepted readiness", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.CheckLegacyUserAPIKeyExchangeClient(ctx, "client"); !errors.Is(err, context.Canceled) {
		t.Fatal("readiness hid caller cancellation", err)
	}
	ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if err := s.CheckLegacyUserAPIKeyExchangeClient(ctx, "client"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("readiness hid the caller deadline", err)
	}
	if err := s.CheckLegacyUserAPIKeyExchangeClient(context.Background(), "unknown-client"); !errors.Is(err, oauth.ErrInvalidClient) {
		t.Fatal("readiness accepted an unknown configured client", err)
	}

	for _, profile := range []string{"no-source", "organization", "modern", "no-keyed-owner"} {
		t.Run(profile, func(t *testing.T) {
			s, _, _, _ := legacyKeyedUnitFixture(t)
			switch profile {
			case "no-source":
				s.config.APIKeyExchange = nil
			case "organization":
				s.organizationAPIKeyID = "organization-a"
			case "modern":
				s.config.Protocol.APIKeyExchange.LegacySHA256 = false
			case "no-keyed-owner":
				s.legacyKeyedExchange = false
			}
			if err := s.CheckLegacyUserAPIKeyExchangeClient(context.Background(), "client"); !errors.Is(err, oauth.ErrInvalidRequest) {
				t.Fatal("unselected legacy keyed owner reached authority IO", err)
			}
		})
	}
}

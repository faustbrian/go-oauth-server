package oauthserver_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

type modernOrganizationAPIKeyTransportStore struct {
	workloadBoundaryStore
	keyed func(context.Context, oauth.TokenCommand, identity.IdempotencyKey) (oauth.TokenResult, error)
}

func (modernOrganizationAPIKeyTransportStore) ModernOrganizationAPIKeyExchangeEnabled() bool {
	return true
}
func (s modernOrganizationAPIKeyTransportStore) ModernOrganizationAPIKeyExchangeRecoveryEnabled() bool {
	return s.keyed != nil
}
func (s modernOrganizationAPIKeyTransportStore) ExchangeModernOrganizationAPIKeyAccessKeyed(ctx context.Context, c oauth.TokenCommand, key identity.IdempotencyKey) (oauth.TokenResult, error) {
	return s.keyed(ctx, c, key)
}

func TestModernOrganizationAPIKeyExchangeUsesSeparateNativeSelection(t *testing.T) {
	sessions, _, _, _ := coreSessionFixture(t)
	config, basic := workloadCoreConfig(t)
	config.Clients[0].Workload = nil
	config.Clients[0].Redirects = []string{"https://client.example/cb"}
	config.Clients[0].APIKeyExchange = true
	config.APIKeyExchange = &oauth.APIKeyExchangePolicy{}
	request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: config.Clients[0].ID, ClientAuthentication: basic,
		SubjectToken: "idk_" + strings.Repeat("A", 43), SubjectTokenType: oauth.APIKeyTokenType, Resource: config.Resource,
		Scopes: []string{"identity:read"}, Network: "192.0.2.1"}
	key, err := identity.NewIdempotencyKey([]byte("organization-operation"))
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	selected := modernOrganizationAPIKeyTransportStore{workloadBoundaryStore: workloadBoundaryStore{call: func(_ context.Context, c oauth.TokenCommand) (oauth.TokenResult, error) {
		calls++
		token, err := oauth.NewToken()
		return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, AccessToken: token, Resource: c.Client.Resource,
			Scopes: c.Request.Scopes, ExpiresAt: config.Clock.Now().Add(time.Minute), IssuedTokenType: oauth.AccessTokenType}, err
	}}, keyed: func(_ context.Context, c oauth.TokenCommand, actual identity.IdempotencyKey) (oauth.TokenResult, error) {
		calls++
		if actual != key || c.Request.CommandID != "" || c.Request.SubjectToken != request.SubjectToken || !c.Client.APIKeyExchange {
			t.Fatal("organization request lost authenticated exact intent or supplied a command")
		}
		return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, CommandID: commandID, Replayed: true}, nil
	}}
	service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: selected})
	if err != nil {
		t.Fatal(err)
	}
	if !service.ModernOrganizationAPIKeyExchangeEnabled() || !service.ModernOrganizationAPIKeyExchangeRecoveryEnabled() || service.ModernUserAPIKeyExchangeEnabled() || service.ModernUserAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("organization and USER transport selections were conflated")
	}
	for _, sourceType := range []string{oauth.APIKeyTokenType, oauth.AccessTokenType} {
		r := request
		r.SubjectTokenType = sourceType
		if sourceType == oauth.AccessTokenType {
			r.SubjectToken = strings.Repeat("A", 43)
		}
		out, err := service.ExchangeModernOrganizationAPIKeyAccess(context.Background(), r)
		if err != nil || out.IssuedTokenType != oauth.AccessTokenType || out.RefreshToken != (oauth.Token{}) || out.IDToken != (oauth.IDToken{}) {
			t.Fatal("organization key or access descendant did not use the existing access owner", err)
		}
	}
	out, err := service.ExchangeModernOrganizationAPIKeyAccessKeyed(context.Background(), request, key)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.CommandID != commandID || !out.Replayed || out.AccessToken != (oauth.Token{}) || out.RefreshToken != (oauth.Token{}) || out.IDToken != (oauth.IDToken{}) || out.Resource != "" || len(out.Scopes) != 0 {
		t.Fatal("organization keyed replay disclosed anything beyond original durability metadata", err)
	}
	for _, mutate := range []func(*oauth.TokenRequest){
		func(r *oauth.TokenRequest) { r.CommandID = commandID },
		func(r *oauth.TokenRequest) { r.ClientAuthentication = oauth.ClientAuthentication{} },
		func(r *oauth.TokenRequest) { r.GrantType = oauth.RefreshTokenGrant },
		func(r *oauth.TokenRequest) { r.Resource = "https://foreign.example" },
		func(r *oauth.TokenRequest) { r.Scopes = []string{"foreign:write"} },
	} {
		r := request
		mutate(&r)
		if _, err := service.ExchangeModernOrganizationAPIKeyAccessKeyed(context.Background(), r, key); err == nil {
			t.Fatal("invalid organization exchange reached its owner")
		}
	}
	if _, err := service.ExchangeModernOrganizationAPIKeyAccessKeyed(context.Background(), request, identity.IdempotencyKey{}); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("empty operation key accepted", err)
	}
	if _, err := service.ExchangeModernUserAPIKeyAccessKeyed(context.Background(), request, key); !errors.Is(err, oauth.ErrUnsupportedGrant) || calls != 3 {
		t.Fatal("USER entry point reached the organization owner", err)
	}
	for _, store := range []oauth.Store{selected.workloadBoundaryStore, modernUserAPIKeyTransportStore{selected.workloadBoundaryStore}} {
		unselected, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
		if err != nil {
			t.Fatal(err)
		}
		if unselected.ModernOrganizationAPIKeyExchangeEnabled() || unselected.ModernOrganizationAPIKeyExchangeRecoveryEnabled() {
			t.Fatal("protocol policy or USER store selected organization custody")
		}
		if _, err := unselected.ExchangeModernOrganizationAPIKeyAccessKeyed(context.Background(), request, key); !errors.Is(err, oauth.ErrUnsupportedGrant) {
			t.Fatal("unselected organization owner accepted keyed exchange", err)
		}
	}
	config.APIKeyExchange.LegacySHA256 = true
	legacy, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: selected})
	if err != nil {
		t.Fatal(err)
	}
	if legacy.ModernOrganizationAPIKeyExchangeEnabled() || legacy.ModernOrganizationAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("legacy profile selected organization transport")
	}
}

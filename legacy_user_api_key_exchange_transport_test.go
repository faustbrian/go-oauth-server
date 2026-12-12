package oauthserver_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	password "github.com/faustbrian/go-password/v2"
)

type legacyUserAPIKeyExchangeService interface {
	LegacyUserAPIKeyExchangeEnabled() bool
	LegacyUserAPIKeyExchangeRecoveryEnabled() bool
	ExchangeLegacyUserAPIKeyAccess(context.Context, oauth.TokenRequest) (oauth.TokenResult, error)
	ExchangeLegacyUserAPIKeyAccessKeyed(context.Context, oauth.TokenRequest, identity.IdempotencyKey) (oauth.TokenResult, error)
}

type legacyUserAPIKeyTransportStore struct {
	workloadBoundaryStore
	selected bool
	keyed    func(context.Context, oauth.TokenCommand, identity.IdempotencyKey) (oauth.TokenResult, error)
}

func (s legacyUserAPIKeyTransportStore) LegacyUserAPIKeyExchangeEnabled() bool {
	return s.selected
}

func (s legacyUserAPIKeyTransportStore) LegacyUserAPIKeyExchangeRecoveryEnabled() bool {
	return s.keyed != nil
}

func (s legacyUserAPIKeyTransportStore) ExchangeLegacyUserAPIKeyAccessKeyed(ctx context.Context, command oauth.TokenCommand, key identity.IdempotencyKey) (oauth.TokenResult, error) {
	return s.keyed(ctx, command, key)
}

func legacyUserAPIKeyTransportFixture(t *testing.T) (oauth.Config, oauth.TokenRequest, identity.IdempotencyKey) {
	t.Helper()
	config, basic := workloadCoreConfig(t)
	config.Clients[0].Workload = nil
	config.Clients[0].Redirects = []string{"https://client.example/cb"}
	config.Clients[0].APIKeyExchange = true
	config.APIKeyExchange = &oauth.APIKeyExchangePolicy{LegacySHA256: true}
	request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: config.Clients[0].ID, ClientAuthentication: basic,
		SubjectToken: "unchanged-existing-bare", SubjectTokenType: oauth.APIKeyTokenType, Resource: config.Resource,
		Scopes: []string{"identity:read"}, Network: "192.0.2.1"}
	key, err := identity.NewIdempotencyKey([]byte("legacy-user-operation"))
	if err != nil {
		t.Fatal(err)
	}
	return config, request, key
}

func newLegacyUserAPIKeyTransport(t *testing.T, config oauth.Config, store oauth.Store) (*oauth.Service, legacyUserAPIKeyExchangeService) {
	t.Helper()
	sessions, _, _, _ := coreSessionFixture(t)
	service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	legacy, ok := any(service).(legacyUserAPIKeyExchangeService)
	if !ok {
		t.Fatal("root service has no separately selected legacy USER exchange entry point")
	}
	return service, legacy
}

func TestLegacyUserAPIKeyExchangeRequiresBothExplicitSelections(t *testing.T) {
	config, request, key := legacyUserAPIKeyTransportFixture(t)
	base := workloadBoundaryStore{call: func(context.Context, oauth.TokenCommand) (oauth.TokenResult, error) {
		t.Fatal("unselected legacy transport reached token storage")
		return oauth.TokenResult{}, nil
	}}
	selected := legacyUserAPIKeyTransportStore{workloadBoundaryStore: base, selected: true,
		keyed: func(context.Context, oauth.TokenCommand, identity.IdempotencyKey) (oauth.TokenResult, error) {
			t.Fatal("unselected legacy transport reached keyed storage")
			return oauth.TokenResult{}, nil
		}}
	for _, test := range []struct {
		name   string
		policy *oauth.APIKeyExchangePolicy
		store  oauth.Store
	}{
		{"no protocol policy", nil, selected},
		{"modern policy", &oauth.APIKeyExchangePolicy{}, selected},
		{"no native selection", config.APIKeyExchange, base},
		{"native selection false", config.APIKeyExchange, legacyUserAPIKeyTransportStore{workloadBoundaryStore: base}},
		{"modern USER owner", config.APIKeyExchange, modernUserAPIKeyTransportStore{base}},
		{"modern organization owner", config.APIKeyExchange, modernOrganizationAPIKeyTransportStore{workloadBoundaryStore: base}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := config
			cfg.APIKeyExchange = test.policy
			_, service := newLegacyUserAPIKeyTransport(t, cfg, test.store)
			if service.LegacyUserAPIKeyExchangeEnabled() || service.LegacyUserAPIKeyExchangeRecoveryEnabled() {
				t.Fatal("policy or another native source implicitly selected legacy USER exchange")
			}
			if _, err := service.ExchangeLegacyUserAPIKeyAccess(context.Background(), request); !errors.Is(err, oauth.ErrUnsupportedGrant) {
				t.Fatal("unselected legacy USER exchange accepted request", err)
			}
			if _, err := service.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), request, key); !errors.Is(err, oauth.ErrUnsupportedGrant) {
				t.Fatal("unselected legacy USER exchange accepted operation key", err)
			}
		})
	}
	_, noRecovery := newLegacyUserAPIKeyTransport(t, config, legacyUserAPIKeyTransportStore{workloadBoundaryStore: base, selected: true})
	if !noRecovery.LegacyUserAPIKeyExchangeEnabled() || noRecovery.LegacyUserAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("unkeyed native selection claimed keyed recovery")
	}
	if _, err := noRecovery.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), request, key); !errors.Is(err, oauth.ErrUnsupportedGrant) {
		t.Fatal("missing recovery owner accepted operation key", err)
	}
}

func TestLegacyUserAPIKeyExchangePreservesBareAndOpaqueSourceBounds(t *testing.T) {
	config, request, key := legacyUserAPIKeyTransportFixture(t)
	keyedCalls, ordinaryCalls := 0, 0
	store := legacyUserAPIKeyTransportStore{selected: true}
	store.workloadBoundaryStore.call = func(_ context.Context, command oauth.TokenCommand) (oauth.TokenResult, error) {
		ordinaryCalls++
		if !reflect.DeepEqual(command.Request, request) {
			t.Fatal("ordinary legacy entry point altered original custody")
		}
		return oauth.TokenResult{}, oauth.ErrInvalidGrant
	}
	store.keyed = func(ctx context.Context, command oauth.TokenCommand, actual identity.IdempotencyKey) (oauth.TokenResult, error) {
		keyedCalls++
		if _, bounded := ctx.Deadline(); !bounded || actual != key || !reflect.DeepEqual(command.Request, request) || !command.Client.APIKeyExchange || command.Client.Workload != nil || command.Client.HumanCodeExchange {
			t.Fatal("keyed legacy exchange altered exact request, caller or bounded operation")
		}
		token, err := oauth.NewToken()
		return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, AccessToken: token, Resource: command.Client.Resource,
			Scopes: command.Request.Scopes, ExpiresAt: config.Clock.Now().Add(time.Minute), IssuedTokenType: oauth.AccessTokenType}, err
	}
	core, service := newLegacyUserAPIKeyTransport(t, config, store)
	if !service.LegacyUserAPIKeyExchangeEnabled() || !service.LegacyUserAPIKeyExchangeRecoveryEnabled() || core.ModernUserAPIKeyExchangeEnabled() || core.ModernOrganizationAPIKeyExchangeEnabled() {
		t.Fatal("legacy USER and modern transport selections were conflated")
	}
	for _, source := range []struct{ wire, kind string }{
		{"x", oauth.APIKeyTokenType},
		{"bare+token/%\x00", oauth.APIKeyTokenType},
		{"idk_" + strings.Repeat("A", 43), oauth.APIKeyTokenType},
		{strings.Repeat("B", 4096), oauth.APIKeyTokenType},
		{strings.Repeat("A", 43), oauth.AccessTokenType},
	} {
		request.SubjectToken, request.SubjectTokenType = source.wire, source.kind
		out, err := service.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), request, key)
		if err != nil || out.AccessToken == (oauth.Token{}) || out.RefreshToken != (oauth.Token{}) || out.IDToken != (oauth.IDToken{}) || out.IssuedTokenType != oauth.AccessTokenType {
			t.Fatal("bounded legacy source or opaque descendant did not use access-only keyed owner", err)
		}
		if _, err := service.ExchangeLegacyUserAPIKeyAccess(context.Background(), request); !errors.Is(err, oauth.ErrInvalidGrant) {
			t.Fatal("unkeyed legacy entry point bypassed existing Token owner", err)
		}
	}
	if keyedCalls != 5 || ordinaryCalls != 5 {
		t.Fatal("legacy entry points did not dispatch to their respective native owner")
	}
	for _, source := range []struct{ wire, kind string }{
		{"", oauth.APIKeyTokenType},
		{strings.Repeat("B", 4097), oauth.APIKeyTokenType},
		{"unchanged-existing-bare", oauth.AccessTokenType},
		{strings.Repeat("B", 4096), oauth.AccessTokenType},
	} {
		request.SubjectToken, request.SubjectTokenType = source.wire, source.kind
		if _, err := service.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), request, key); !errors.Is(err, oauth.ErrInvalidRequest) {
			t.Fatal("legacy API-key syntax weakened opaque access syntax or source bounds", err)
		}
	}
	if keyedCalls != 5 || ordinaryCalls != 5 {
		t.Fatal("invalid subject reached native owner")
	}
}

func TestLegacyUserAPIKeyExchangeKeyedAdmissionAndMetadataOnlyRecovery(t *testing.T) {
	config, request, key := legacyUserAPIKeyTransportFixture(t)
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	recovered := oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, CommandID: commandID, Replayed: true, Resource: config.Resource, Scopes: []string{"identity:read"}}
	store := legacyUserAPIKeyTransportStore{selected: true, keyed: func(context.Context, oauth.TokenCommand, identity.IdempotencyKey) (oauth.TokenResult, error) {
		calls++
		return recovered, nil
	}}
	_, service := newLegacyUserAPIKeyTransport(t, config, store)
	out, err := service.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), request, key)
	if err != nil || !reflect.DeepEqual(out, oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, CommandID: commandID, Replayed: true}) {
		t.Fatal("committed replay exposed more than original durability metadata", err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*oauth.TokenRequest)
		want   error
	}{
		{"trusted command", func(r *oauth.TokenRequest) { r.CommandID = commandID }, oauth.ErrInvalidRequest},
		{"missing Basic", func(r *oauth.TokenRequest) { r.ClientAuthentication = oauth.ClientAuthentication{} }, oauth.ErrInvalidClient},
		{"other grant", func(r *oauth.TokenRequest) { r.GrantType = oauth.RefreshTokenGrant }, oauth.ErrUnsupportedGrant},
		{"foreign target", func(r *oauth.TokenRequest) { r.Resource = "https://foreign.example" }, oauth.ErrInvalidRequest},
		{"conflicting target", func(r *oauth.TokenRequest) { r.Audience = config.Resource }, oauth.ErrInvalidRequest},
		{"scope expansion", func(r *oauth.TokenRequest) { r.Scopes = []string{"foreign:write"} }, oauth.ErrInvalidScope},
		{"other token type", func(r *oauth.TokenRequest) { r.SubjectTokenType = "urn:ietf:params:oauth:token-type:id_token" }, oauth.ErrInvalidRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := request
			test.mutate(&r)
			if _, err := service.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), r, key); !errors.Is(err, test.want) {
				t.Fatal("invalid keyed legacy request was not rejected by root admission", err)
			}
		})
	}
	if _, err := service.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), request, identity.IdempotencyKey{}); !errors.Is(err, oauth.ErrInvalidRequest) || calls != 1 {
		t.Fatal("invalid caller operation reached native recovery", err)
	}
	recovered.AccessToken, err = oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	out, err = service.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), request, key)
	if !errors.Is(err, oauth.ErrUnavailable) || !reflect.DeepEqual(out, oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, CommandID: commandID, Replayed: true}) {
		t.Fatal("replay credential escaped root result sanitization", err)
	}
}

func TestLegacyUserAPIKeyExchangeRejectsOtherConfiguredClientProfiles(t *testing.T) {
	config, request, key := legacyUserAPIKeyTransportFixture(t)
	request.SubjectTokenType, request.SubjectToken = oauth.AccessTokenType, strings.Repeat("A", 43)
	calls := 0
	store := legacyUserAPIKeyTransportStore{selected: true, workloadBoundaryStore: workloadBoundaryStore{
		call: func(_ context.Context, command oauth.TokenCommand) (oauth.TokenResult, error) {
			calls++
			token, err := oauth.NewToken()
			return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, AccessToken: token, Resource: command.Client.Resource,
				Scopes: command.Request.Scopes, ExpiresAt: config.Clock.Now().Add(10 * time.Second), IssuedTokenType: oauth.AccessTokenType}, err
		}}, keyed: func(context.Context, oauth.TokenCommand, identity.IdempotencyKey) (oauth.TokenResult, error) {
		t.Fatal("legacy USER entry point dispatched a human or workload client to keyed custody")
		return oauth.TokenResult{}, nil
	}}
	for _, profile := range []string{"workload", "human"} {
		client := config.Clients[0]
		client.ID, client.APIKeyExchange = profile+"-client", false
		if profile == "workload" {
			config.WorkloadExchange = &oauth.WorkloadExchangePolicy{}
			var err error
			client.Workload, err = oauth.NewWorkload("machine-tenant", "worker-a", 30*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			client.Redirects = nil
		} else {
			config.HumanCodeExchange = &oauth.HumanCodeExchangePolicy{}
			client.HumanCodeExchange = true
		}
		const testSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		secret, err := password.NewSecret([]byte(testSecret))
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := oauth.NewClientSecretVerifier(client.ID, client.Version, secret)
		secret.Destroy()
		if err != nil {
			t.Fatal(err)
		}
		config.Clients = append(config.Clients, client)
		config.ClientSecrets = append(config.ClientSecrets, verifier)
		core, service := newLegacyUserAPIKeyTransport(t, config, store)
		r := request
		r.ClientID, r.ClientAuthentication = client.ID, preflightBasic(t, client.ID, testSecret)
		if _, err := core.Token(context.Background(), r); err != nil {
			t.Fatal("separately configured exchange client is not otherwise supported", err)
		}
		before := calls
		if _, err := service.ExchangeLegacyUserAPIKeyAccess(context.Background(), r); !errors.Is(err, oauth.ErrUnsupportedGrant) {
			t.Fatal("legacy USER transport selected another supported client class", err)
		}
		if _, err := service.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), r, key); !errors.Is(err, oauth.ErrUnsupportedGrant) || calls != before {
			t.Fatal("legacy USER keyed transport selected another supported client class", err)
		}
	}
}

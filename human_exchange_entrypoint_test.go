package oauthserver_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	password "github.com/faustbrian/go-password/v2"
)

func TestHumanCodeExchangeEntrypointRequiresExplicitSelection(t *testing.T) {
	var absent *oauth.Service
	if absent.HumanCodeExchangeEnabled() || new(oauth.Service).HumanCodeExchangeEnabled() {
		t.Fatal("absent service selected human exchange")
	}
	config, credential := workloadCoreConfig(t)
	request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: config.Clients[0].ID,
		ClientAuthentication: credential, SubjectToken: strings.Repeat("A", 43), SubjectTokenType: oauth.AccessTokenType,
		Resource: config.Resource, Scopes: []string{"identity:read"}, Network: "192.0.2.1"}
	store := workloadBoundaryStore{call: func(context.Context, oauth.TokenCommand) (oauth.TokenResult, error) {
		t.Fatal("unselected human exchange reached persistence")
		return oauth.TokenResult{}, nil
	}}
	service, err := oauth.NewService(config, oauth.Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if service.HumanCodeExchangeEnabled() {
		t.Fatal("workload configuration selected human exchange")
	}
	if out, err := service.ExchangeHumanAccess(context.Background(), request); !errors.Is(err, oauth.ErrUnsupportedGrant) || out.AccessToken != (oauth.Token{}) {
		t.Fatal("unselected entrypoint did not reject before persistence", err)
	}
}

func TestExchangeHumanAccessSelectsOnlyHumanClientAndExchangeGrant(t *testing.T) {
	ctx := context.Background()
	config, credential := workloadCoreConfig(t)
	client := &config.Clients[0]
	client.Workload = nil
	client.Redirects = []string{"https://client.example/cb"}
	client.HumanCodeExchange = true
	config.HumanCodeExchange = &oauth.HumanCodeExchangePolicy{}
	sessions, _, _, _ := coreSessionFixture(t)
	request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: client.ID, ClientAuthentication: credential,
		SubjectToken: strings.Repeat("A", 43), SubjectTokenType: oauth.AccessTokenType,
		Resource: client.Resource, Scopes: []string{"identity:read"}, Network: "192.0.2.1"}
	calls := 0
	store := workloadBoundaryStore{call: func(bounded context.Context, command oauth.TokenCommand) (oauth.TokenResult, error) {
		calls++
		if _, ok := bounded.Deadline(); !ok {
			t.Fatal("exchange owner received an unbounded context")
		}
		token, err := oauth.NewToken()
		return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, AccessToken: token, Resource: command.Client.Resource,
			Scopes: command.Request.Scopes, ExpiresAt: config.Clock.Now().Add(10 * time.Second), IssuedTokenType: oauth.AccessTokenType}, err
	}}
	service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := service.ExchangeHumanAccess(ctx, request); !service.HumanCodeExchangeEnabled() || err != nil || out.IssuedTokenType != oauth.AccessTokenType || out.AccessToken == (oauth.Token{}) || calls != 1 {
		t.Fatal("selected human entrypoint did not reuse exchange owner", err)
	}
	for _, grant := range []oauth.GrantType{oauth.AuthorizationCodeGrant, oauth.RefreshTokenGrant, oauth.ClientCredentialsGrant} {
		t.Run(string(grant), func(t *testing.T) {
			other := request
			other.GrantType = grant
			other.SubjectToken, other.SubjectTokenType = "", ""
			if out, err := service.ExchangeHumanAccess(ctx, other); !errors.Is(err, oauth.ErrUnsupportedGrant) || out.AccessToken != (oauth.Token{}) || calls != 1 {
				t.Fatal("human exchange selected another grant", err)
			}
		})
	}
	for _, rejected := range []struct {
		name string
		edit func(*oauth.TokenRequest)
		want error
	}{
		{"missing Basic custody", func(r *oauth.TokenRequest) { r.ClientAuthentication = oauth.ClientAuthentication{} }, oauth.ErrInvalidClient},
		{"scope expansion", func(r *oauth.TokenRequest) { r.Scopes = []string{"foreign:write"} }, oauth.ErrInvalidScope},
	} {
		t.Run(rejected.name, func(t *testing.T) {
			other := request
			rejected.edit(&other)
			if out, err := service.ExchangeHumanAccess(ctx, other); !errors.Is(err, rejected.want) || out.AccessToken != (oauth.Token{}) || calls != 1 {
				t.Fatal("human entrypoint skipped existing request admission", err)
			}
		})
	}
	for _, profile := range []string{"workload", "api-key"} {
		t.Run(profile, func(t *testing.T) {
			otherClient := config.Clients[0]
			otherClient.ID, otherClient.HumanCodeExchange = profile+"-client", false
			if profile == "workload" {
				config.WorkloadExchange = &oauth.WorkloadExchangePolicy{}
				otherClient.Workload, err = oauth.NewWorkload("machine-tenant", "worker-a", 30*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				otherClient.Redirects = nil
			} else {
				config.APIKeyExchange = &oauth.APIKeyExchangePolicy{}
				otherClient.APIKeyExchange = true
			}
			const testSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			secret, err := password.NewSecret([]byte(testSecret))
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := oauth.NewClientSecretVerifier(otherClient.ID, otherClient.Version, secret)
			secret.Destroy()
			if err != nil {
				t.Fatal(err)
			}
			config.Clients = append(config.Clients, otherClient)
			config.ClientSecrets = append(config.ClientSecrets, verifier)
			mixed, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
			if err != nil {
				t.Fatal(err)
			}
			other := request
			other.ClientID, other.ClientAuthentication = otherClient.ID, preflightBasic(t, otherClient.ID, testSecret)
			before := calls
			if out, err := mixed.Token(ctx, other); err != nil || out.IssuedTokenType != oauth.AccessTokenType || calls != before+1 {
				t.Fatal("configured alternate client was not otherwise supported", err)
			}
			if out, err := mixed.ExchangeHumanAccess(ctx, other); !errors.Is(err, oauth.ErrUnsupportedGrant) || out.AccessToken != (oauth.Token{}) || calls != before+1 {
				t.Fatal("human entrypoint selected a different configured client profile", err)
			}
		})
	}
}

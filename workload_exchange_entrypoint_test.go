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

func TestExchangeWorkloadAccessDoesNotSelectHumanExchange(t *testing.T) {
	ctx := context.Background()
	cfg, credential := workloadCoreConfig(t)
	cfg.WorkloadExchange = &oauth.WorkloadExchangePolicy{MaximumDepth: 4, ClockUncertainty: time.Second}
	client := cfg.Clients[0]
	request := oauth.TokenRequest{
		GrantType: oauth.TokenExchangeGrant, ClientID: client.ID, ClientAuthentication: credential,
		SubjectToken: strings.Repeat("A", 43), SubjectTokenType: oauth.AccessTokenType,
		Resource: client.Resource, Scopes: []string{"identity:read"}, Network: "192.0.2.1",
	}
	calls := 0
	store := workloadBoundaryStore{call: func(_ context.Context, command oauth.TokenCommand) (oauth.TokenResult, error) {
		calls++
		token, err := oauth.NewToken()
		return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, AccessToken: token, Resource: command.Client.Resource,
			Scopes: command.Request.Scopes, ExpiresAt: cfg.Clock.Now().Add(10 * time.Second), IssuedTokenType: oauth.AccessTokenType}, err
	}}
	service, err := oauth.NewService(cfg, oauth.Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := service.ExchangeWorkloadAccess(ctx, request); !service.WorkloadExchangeEnabled() || err != nil || got.IssuedTokenType != oauth.AccessTokenType || calls != 1 {
		t.Fatal("selected workload access did not reach the existing exchange owner", err)
	}
	otherGrant := request
	otherGrant.GrantType = oauth.ClientCredentialsGrant
	otherGrant.SubjectToken, otherGrant.SubjectTokenType = "", ""
	if successful, err := service.ExchangeWorkloadAccess(ctx, otherGrant); !errors.Is(err, oauth.ErrUnsupportedGrant) || successful.AccessToken != (oauth.Token{}) || calls != 1 {
		t.Fatal("the workload exchange entry point admitted another grant", err)
	}

	// This is a separately supported human client, not an invalid client
	// that would be denied regardless of the selected transport entry point.
	humanClient := client
	humanClient.ID = "human-endpoint"
	humanClient.Workload = nil
	humanClient.Redirects = []string{"https://client.example/cb"}
	humanClient.HumanCodeExchange = true
	token, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := password.NewSecret([]byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier(humanClient.ID, humanClient.Version, secret)
	secret.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Clients = append(cfg.Clients, humanClient)
	cfg.ClientSecrets = append(cfg.ClientSecrets, verifier)
	cfg.HumanCodeExchange = &oauth.HumanCodeExchangePolicy{MaximumDepth: 4, ClockUncertainty: time.Second}
	sessions, _, _, _ := coreSessionFixture(t)
	mixed, err := oauth.NewService(cfg, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	humanRequest := request
	humanRequest.ClientID = humanClient.ID
	humanRequest.ClientAuthentication = preflightBasic(t, humanClient.ID, wire)
	if got, err := mixed.Token(ctx, humanRequest); err != nil || got.IssuedTokenType != oauth.AccessTokenType || calls != 2 {
		t.Fatal("existing entry point lost proven human exchange", err)
	}
	if invalid, err := mixed.ExchangeWorkloadAccess(ctx, humanRequest); !errors.Is(err, oauth.ErrUnsupportedGrant) || invalid.AccessToken != (oauth.Token{}) || calls != 2 {
		t.Fatal("the workload-only entry point reached human exchange persistence", err)
	}
}

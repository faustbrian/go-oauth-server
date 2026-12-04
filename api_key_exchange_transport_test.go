package oauthserver_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	password "github.com/faustbrian/go-password/v2"
)

type modernUserAPIKeyTransportStore struct{ workloadBoundaryStore }

func (modernUserAPIKeyTransportStore) ModernUserAPIKeyExchangeEnabled() bool { return true }

func TestModernUserAPIKeyTransportUsesExistingExchangeOwner(t *testing.T) {
	sessions, _, now, _ := coreSessionFixture(t)
	config := coreConfig(t, now)
	client := &config.Clients[0]
	client.Public, client.AuthenticationMethod, client.APIKeyExchange = false, "client_secret_basic", true
	config.APIKeyExchange = &oauth.APIKeyExchangePolicy{}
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
	config.ClientSecrets = []oauth.ClientSecretVerifier{verifier}
	workloadClient := *client
	workloadClient.ID, workloadClient.APIKeyExchange, workloadClient.Redirects = "workload-client", false, nil
	workloadClient.Workload, err = oauth.NewWorkload("tenant", "worker", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	workloadSecret, err := password.NewSecret([]byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	workloadVerifier, err := oauth.NewClientSecretVerifier(workloadClient.ID, workloadClient.Version, workloadSecret)
	workloadSecret.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	config.Clients = append(config.Clients, workloadClient)
	config.ClientSecrets = append(config.ClientSecrets, workloadVerifier)
	config.WorkloadExchange = &oauth.WorkloadExchangePolicy{}
	calls := 0
	store := workloadBoundaryStore{call: func(_ context.Context, command oauth.TokenCommand) (oauth.TokenResult, error) {
		calls++
		if !command.Client.APIKeyExchange || command.Client.Workload != nil || command.Client.HumanCodeExchange {
			t.Fatal("modern USER transport changed the native client authority")
		}
		token, err := oauth.NewToken()
		return oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, AccessToken: token, Resource: command.Client.Resource,
			Scopes: command.Request.Scopes, ExpiresAt: now.Add(time.Minute), IssuedTokenType: oauth.AccessTokenType}, err
	}}
	unselected, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if unselected.ModernUserAPIKeyExchangeEnabled() {
		t.Fatal("root policy alone claimed the actual native USER source")
	}
	selected := modernUserAPIKeyTransportStore{store}
	service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: selected})
	if err != nil {
		t.Fatal(err)
	}
	if !service.ModernUserAPIKeyExchangeEnabled() {
		t.Fatal("configured modern USER exchange is unavailable to transport selection")
	}
	fields := url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {"idk_" + strings.Repeat("A", 43)},
		"subject_token_type": {oauth.APIKeyTokenType}, "resource": {client.Resource}, "scope": {"identity:read"}}
	for _, sourceType := range []string{oauth.APIKeyTokenType, oauth.AccessTokenType} {
		if sourceType == oauth.AccessTokenType {
			fields.Set("subject_token", strings.Repeat("A", 43))
		}
		fields.Set("subject_token_type", sourceType)
		request, err := oauth.ParseTokenFormWithClientAuthentication(fields.Encode(), []string{clientBasicHeader(client.ID, testSecret)})
		if err != nil {
			t.Fatal("ordinary modern key or descendant failed native parsing", err)
		}
		request.Network = "192.0.2.1"
		out, err := service.ExchangeModernUserAPIKeyAccess(context.Background(), request)
		if err != nil || out.IssuedTokenType != oauth.AccessTokenType || out.RefreshToken != (oauth.Token{}) || out.IDToken != (oauth.IDToken{}) {
			t.Fatal("selected modern key or descendant did not use native access-only exchange", err)
		}
	}
	if calls != 2 {
		t.Fatal("ordinary exchanges did not reach the existing owner")
	}
	workloadRequest, err := oauth.ParseTokenFormWithClientAuthentication(fields.Encode(), []string{clientBasicHeader(workloadClient.ID, testSecret)})
	if err != nil {
		t.Fatal(err)
	}
	workloadRequest.Network = "192.0.2.1"
	if _, err := service.ExchangeModernUserAPIKeyAccess(context.Background(), workloadRequest); !errors.Is(err, oauth.ErrUnsupportedGrant) || calls != 2 {
		t.Fatal("modern USER transport selected the issuer's separate workload client", err)
	}
	config.APIKeyExchange.LegacySHA256 = true
	legacy, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: selected})
	if err != nil {
		t.Fatal(err)
	}
	if legacy.ModernUserAPIKeyExchangeEnabled() {
		t.Fatal("legacy configuration selected the modern USER transport")
	}
	request := oauth.TokenRequest{GrantType: oauth.TokenExchangeGrant, ClientID: client.ID, Network: "192.0.2.1"}
	if _, err := legacy.ExchangeModernUserAPIKeyAccess(context.Background(), request); !errors.Is(err, oauth.ErrUnsupportedGrant) || calls != 2 {
		t.Fatal("modern transport did not retain its startup selection", err)
	}
}

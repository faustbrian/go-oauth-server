package oauthserver_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

func humanCodeSourceConfig(t *testing.T, now time.Time) oauth.Config {
	t.Helper()
	config, _ := workloadCoreConfig(t)
	config.Clock = clockFunc(func() time.Time { return now })
	config.Clients[0].Workload = nil
	config.Clients[0].Redirects = []string{"https://client.example/cb"}
	config.Clients[0].HumanCodeExchange = true
	config.HumanCodeExchange = &oauth.HumanCodeExchangePolicy{}
	return config
}

// This seam checks root admission and delegation, not durable code issuance.
// Native PostgreSQL and Reference consumers retain the issuance/replay proof.
type humanCodeSourceStore struct {
	authorizationStore
	continueCall func(context.Context, oauth.ContinuationCommand) (oauth.AuthorizeResult, error)
}

func (s humanCodeSourceStore) Continue(ctx context.Context, command oauth.ContinuationCommand) (oauth.AuthorizeResult, error) {
	return s.continueCall(ctx, command)
}

func TestAuthorizeHumanCodeSourceUsesOrdinaryAuthorizationAndContinue(t *testing.T) {
	sessions, bearer, now, observed := coreSessionFixture(t)
	config := humanCodeSourceConfig(t, now)
	request := oauth.AuthorizeRequest{TenantID: "tenant", Session: bearer, Request: coreAuthorization(), Network: "192.0.2.1"}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	authorizations, continuations := 0, 0
	store := humanCodeSourceStore{
		authorizationStore: authorizationStore{call: func(ctx context.Context, command oauth.AuthorizationCommand) (oauth.AuthorizeResult, error) {
			authorizations++
			if _, bounded := ctx.Deadline(); !bounded || command.Session.ValidateAt(now) != nil || command.Session.ValidUntil() != observed.ValidUntil.Add(-time.Millisecond) {
				t.Fatal("source authorization lost original bounded session authority")
			}
			if !reflect.DeepEqual(command.Request, request.Request) || !command.Client.HumanCodeExchange || command.Client.Public || command.OIDC != nil || command.SubjectCandidate != nil {
				t.Fatal("pure OAuth request or configured human client changed")
			}
			continuation, err := oauth.NewToken()
			return oauth.AuthorizeResult{Outcome: oauth.ConsentRequired, Continuation: continuation, ExpiresAt: now.Add(config.ContinuationTTL)}, err
		}},
		continueCall: func(ctx context.Context, command oauth.ContinuationCommand) (oauth.AuthorizeResult, error) {
			continuations++
			if _, bounded := ctx.Deadline(); !bounded || command.Session.ValidateAt(now) != nil || !command.Request.Approve || command.Request.CSRF != csrf || command.Request.TenantID != request.TenantID || command.Request.Origin != config.Issuer.String() {
				t.Fatal("ordinary continuation lost protected browser custody")
			}
			code, err := oauth.NewToken()
			return oauth.AuthorizeResult{Outcome: oauth.AuthorizationRedirect, Code: code, ExpiresAt: now.Add(config.CodeTTL), Request: request.Request}, err
		},
	}
	service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	interaction, err := service.AuthorizeHumanCodeSource(context.Background(), request)
	if err != nil || interaction.Outcome != oauth.ConsentRequired || interaction.Code != (oauth.Token{}) || interaction.RedirectURI != "" || authorizations != 1 {
		t.Fatal("selected pure OAuth source did not retain ordinary consent interaction", err)
	}
	wire, err := interaction.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Continue(context.Background(), oauth.ContinueRequest{TenantID: request.TenantID, Session: bearer, CSRF: csrf, ClientID: request.Request.ClientID, Continuation: wire, Origin: config.Issuer.String(), Network: request.Network, Approve: true})
	if err != nil || result.Outcome != oauth.AuthorizationRedirect || result.Code == (oauth.Token{}) || result.RedirectURI != request.Request.RedirectURI || result.State != request.Request.State || continuations != 1 {
		t.Fatal("selected source did not use ordinary protected continuation", err)
	}
	observed.Active = false
	login, err := service.AuthorizeHumanCodeSource(context.Background(), request)
	if err != nil || login.Outcome != oauth.LoginRequired || authorizations != 1 {
		t.Fatal("selected source bypassed current session authority", err)
	}
}

func TestAuthorizeHumanCodeSourceRequiresExplicitConfiguredHumanProfile(t *testing.T) {
	for _, profile := range []string{"disabled", "ordinary", "public", "workload", "api-key"} {
		t.Run(profile, func(t *testing.T) {
			sessions, bearer, now, _ := coreSessionFixture(t)
			config := humanCodeSourceConfig(t, now)
			config.HumanCodeExchange = nil
			switch profile {
			case "ordinary":
				config.Clients[0].HumanCodeExchange = false
			case "public":
				config = coreConfig(t, now)
			case "workload":
				config, _ = workloadCoreConfig(t)
			case "api-key":
				config.Clients[0].HumanCodeExchange = false
				config.Clients[0].APIKeyExchange = true
				config.APIKeyExchange = &oauth.APIKeyExchangePolicy{}
			}
			store := authorizationStore{call: func(context.Context, oauth.AuthorizationCommand) (oauth.AuthorizeResult, error) {
				t.Fatal("unselected source reached authorization storage")
				return oauth.AuthorizeResult{}, nil
			}}
			service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
			if err != nil {
				t.Fatal("legitimate independent profile failed construction", err)
			}
			result, err := service.AuthorizeHumanCodeSource(context.Background(), oauth.AuthorizeRequest{TenantID: "tenant", Session: bearer, Request: coreAuthorization(), Network: "192.0.2.1"})
			if !errors.Is(err, oauth.ErrInvalidRequest) || result.Outcome != 0 || result.Code != (oauth.Token{}) || result.Continuation != (oauth.Token{}) {
				t.Fatal("unselected profile acquired human-source authorization", err)
			}
		})
	}
}

func TestAuthorizeHumanCodeSourceDoesNotSelectOIDCInputs(t *testing.T) {
	for _, field := range []string{"prompt", "nonce", "max_age", "openid", "profile", "email", "address", "phone", "offline_access"} {
		t.Run(field, func(t *testing.T) {
			sessions, bearer, now, _ := coreSessionFixture(t)
			config := humanCodeSourceConfig(t, now)
			store := authorizationStore{call: func(context.Context, oauth.AuthorizationCommand) (oauth.AuthorizeResult, error) {
				t.Fatal("OIDC-shaped source reached authorization storage")
				return oauth.AuthorizeResult{}, nil
			}}
			service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
			if err != nil {
				t.Fatal(err)
			}
			request := coreAuthorization()
			switch field {
			case "prompt":
				request.Prompt = "consent"
			case "nonce":
				request.Nonce = "original-nonce"
			case "max_age":
				request.MaxAge = new(uint32)
			default:
				request.Scopes = append(request.Scopes, field)
			}
			result, err := service.AuthorizeHumanCodeSource(context.Background(), oauth.AuthorizeRequest{TenantID: "tenant", Session: bearer, Request: request, Network: "192.0.2.1"})
			if !errors.Is(err, oauth.ErrInvalidRequest) || result.Outcome != 0 {
				t.Fatal("OIDC input selected pure OAuth human-source entrypoint", err)
			}
		})
	}
}

func TestAuthorizeHumanCodeSourceDoesNotSelectOtherConfiguredOrManagedClients(t *testing.T) {
	for _, managed := range []bool{false, true} {
		t.Run(map[bool]string{false: "configured-public", true: "managed-public"}[managed], func(t *testing.T) {
			sessions, bearer, now, _ := coreSessionFixture(t)
			config := humanCodeSourceConfig(t, now)
			other := coreConfig(t, now).Clients[0]
			other.ID = "other-public-client"
			store := publicRegistryStore{authorizationStore: authorizationStore{call: func(context.Context, oauth.AuthorizationCommand) (oauth.AuthorizeResult, error) {
				t.Fatal("another client reached selected human-source persistence")
				return oauth.AuthorizeResult{}, nil
			}}}
			if managed {
				other.ID = "managed.abcdefghijklmnopqrstuw"
				config.ManagedClients = &oauth.ManagedClientPolicy{Owner: other.Owner, TenantID: "tenant", Redirects: other.Redirects, Scopes: config.Scopes, PublicClients: true}
				store.client = other
			} else {
				config.Clients = append(config.Clients, other)
			}
			service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store, Clients: store})
			if err != nil {
				t.Fatal("valid mixed issuer failed construction", err)
			}
			request := coreAuthorization()
			request.ClientID = other.ID
			result, err := service.AuthorizeHumanCodeSource(context.Background(), oauth.AuthorizeRequest{TenantID: "tenant", Session: bearer, Request: request, Network: "192.0.2.1"})
			if !errors.Is(err, oauth.ErrInvalidRequest) || result.Outcome != 0 {
				t.Fatal("enabled policy implicitly selected another client", err)
			}
		})
	}
}

package oauthserver_test

import (
	"context"
	"errors"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

type userInfoDeadlineStore struct {
	oauth.Store
	read func(context.Context, oauth.UserInfoCommand) (oauth.OIDCClaimsInput, error)
}

func (s userInfoDeadlineStore) UserInfo(ctx context.Context, c oauth.UserInfoCommand) (oauth.OIDCClaimsInput, error) {
	return s.read(ctx, c)
}

func TestUserInfoSourceCannotRenewOriginalNativeAuthorityDeadline(t *testing.T) {
	sessions, _, now, _ := coreSessionFixture(t)
	config := coreConfig(t, now)
	config.Clock = clockFunc(func() time.Time { return now })
	config.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
	config.Clients[0].Scopes = append(config.Clients[0].Scopes, "openid", "email")
	deadline := now.Add(time.Second)
	store := userInfoDeadlineStore{read: func(context.Context, oauth.UserInfoCommand) (oauth.OIDCClaimsInput, error) {
		now = deadline
		return oauth.OIDCClaimsInput{Issuer: config.Issuer, ClientID: config.Clients[0].ID, TenantID: "tenant", UserID: "user", ExpectedSubject: "subject", Scopes: []string{"openid", "email"}, UserInfo: true, ExpiresAt: now.Add(time.Minute), AuthorityExpiresAt: deadline}, nil
	}}
	service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	token, _ := oauth.NewToken()
	wire, _ := token.Reveal()
	if out, err := service.UserInfoSource(context.Background(), oauth.UserInfoRequest{ClientID: config.Clients[0].ID, AccessToken: wire}); !errors.Is(err, oauth.ErrAccessDenied) || out.UserID != "" || out.Identifiers != nil {
		t.Fatal("return boundary renewed original native deadline", err)
	}
}

type bearerUserInfoFixture struct {
	oauth.Store
	read func(context.Context, oauth.UserInfoBearerRequest) (oauth.OIDCClaimsInput, error)
}

func (s bearerUserInfoFixture) UserInfoByBearer(ctx context.Context, r oauth.UserInfoBearerRequest) (oauth.OIDCClaimsInput, error) {
	return s.read(ctx, r)
}

func TestBearerUserInfoSourceUsesCurrentOwnerWithoutRenewingDeadline(t *testing.T) {
	sessions, _, now, _ := coreSessionFixture(t)
	config := coreConfig(t, now)
	config.Clock = clockFunc(func() time.Time { return now })
	config.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid"})
	config.Clients[0].Scopes = append(config.Clients[0].Scopes, "openid")
	token, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	deadline := now.Add(time.Second)
	projection := oauth.OIDCClaimsInput{
		Issuer: config.Issuer, Environment: config.Environment, ClientID: config.Clients[0].ID,
		TenantID: "tenant", UserID: "user", ExpectedSubject: "subject", Scopes: []string{"openid"},
		UserInfo: true, ExpiresAt: now.Add(time.Minute), AuthorityExpiresAt: deadline,
	}
	store := bearerUserInfoFixture{read: func(_ context.Context, r oauth.UserInfoBearerRequest) (oauth.OIDCClaimsInput, error) {
		if r.AccessToken != wire {
			t.Fatal("native source received a different bearer")
		}
		return projection, nil
	}}
	service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.UserInfoBearerRequest{AccessToken: wire}
	out, err := service.UserInfoSourceByBearer(context.Background(), request)
	if err != nil || out.ClientID != projection.ClientID || out.ExpectedSubject != projection.ExpectedSubject || !out.AuthorityExpiresAt.Equal(deadline) {
		t.Fatal("selected bearer source did not preserve native owner and deadline", err)
	}
	projection.ClientID = "unregistered-client"
	if denied, err := service.UserInfoSourceByBearer(context.Background(), request); !errors.Is(err, oauth.ErrAccessDenied) || denied.UserID != "" {
		t.Fatal("Bearer UserInfo disclosed a projection without a current client", err)
	}
	projection.ClientID = config.Clients[0].ID
	projection.AuthorityExpiresAt = now.Add(21 * time.Second)
	if denied, err := service.UserInfoSourceByBearer(context.Background(), request); !errors.Is(err, oauth.ErrAccessDenied) || denied.UserID != "" {
		t.Fatal("Bearer UserInfo accepted a deadline beyond the authority window", err)
	}
	projection.AuthorityExpiresAt = deadline
	now = deadline
	if denied, err := service.UserInfoSourceByBearer(context.Background(), request); !errors.Is(err, oauth.ErrAccessDenied) || denied.UserID != "" {
		t.Fatal("Bearer UserInfo renewed the original deadline", err)
	}
	disabled, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: userInfoDeadlineStore{}})
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := disabled.UserInfoSourceByBearer(context.Background(), request); !errors.Is(err, oauth.ErrAccessDenied) || denied.UserID != "" {
		t.Fatal("client-bound-only store silently selected a Bearer UserInfo profile", err)
	}
}

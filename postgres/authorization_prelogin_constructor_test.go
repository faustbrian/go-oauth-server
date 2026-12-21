package oauthpostgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestAuthorizationPreloginNativeConstructionIsExplicitAndDoesNoIO(t *testing.T) {
	pool, err := database.Connect(t.Context(), database.Config{DSN: "postgres://constructor@127.0.0.1:1/unused?sslmode=disable", StartupPolicy: database.StartupLazy, Configure: func(c *database.PoolConfig) error {
		c.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
			t.Error("selected construction attempted database I/O")
			return errors.New("constructor database I/O forbidden")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	c, keys := workloadConstructorConfig(t)
	owner := c.Protocol.Clients[0].Owner
	client := c.Protocol.Clients[0]
	client.Workload, client.Public, client.AuthenticationMethod = nil, true, "none"
	client.Redirects = []string{"https://client.example/cb"}
	c.Protocol.Clients, c.Protocol.ClientSecrets = []oauth.Client{client}, nil
	c.WorkloadAuthority = oauthpostgres.WorkloadAuthorityConfig{}
	c.Protocol.ManagedClients = &oauth.ManagedClientPolicy{Owner: owner, TenantID: "tenant", Redirects: []string{"https://client.example/cb"}, Scopes: c.Protocol.Scopes, PublicClients: true}
	c.ConsentManagement, c.PublicClients = true, true
	lookup, _ := session.NewDigestKey(11, []byte("01234567890123456789012345678901"))
	csrf, _ := session.NewCSRFKey(12, []byte("12345678901234567890123456789012"))
	c.Session = sessionpg.SessionServiceConfig{Repository: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "browser", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "browser", Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}}}
	c.CSRFKeys = []session.CSRFKey{csrf}
	legacy, err := oauthpostgres.NewStore(pool, c, keys)
	if err != nil || legacy.AuthorizationPreloginConfigured() {
		t.Fatal("legacy native store selected prelogin", err)
	}
	flowKey, _ := session.NewDigestKey(1, []byte("23456789012345678901234567890123"))
	selection := oauthpostgres.AuthorizationPreloginConfig{ActorID: "oauth-service", LookupKeys: []session.DigestKey{flowKey}, ActiveLookupKeyVersion: 1}
	selected, err := oauthpostgres.NewAuthorizationPreloginStore(pool, c, keys, selection)
	if err != nil || !selected.AuthorizationPreloginConfigured() {
		t.Fatal("complete selected native owner unavailable at startup", err)
	}
	if out, err := oauthpostgres.NewPublicBearerUserInfoAuthorizationPreloginStore(pool, c, keys, selection); err == nil || out != nil {
		t.Fatal("composite bypassed existing public bearer UserInfo selection")
	}
	public := c
	public.Protocol.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid"})
	policy := *public.Protocol.ManagedClients
	policy.PublicOIDC = true
	public.Protocol.ManagedClients = &policy
	composite, err := oauthpostgres.NewPublicBearerUserInfoAuthorizationPreloginStore(pool, public, keys, selection)
	if err != nil || !composite.AuthorizationPreloginConfigured() {
		t.Fatal("existing public bearer issuer could not compose original prelogin owner", err)
	}
	ordinary, err := oauthpostgres.NewPublicBearerUserInfoStore(pool, public, keys)
	if err != nil || ordinary.AuthorizationPreloginConfigured() {
		t.Fatal("composite changed ordinary public bearer selection", err)
	}
	selection.LookupKeys[0] = session.DigestKey{}
	if !selected.AuthorizationPreloginConfigured() {
		t.Fatal("caller mutated selected native key custody")
	}
	for _, variant := range []string{"zero-key", "wrong-active", "duplicate", "empty-actor"} {
		t.Run(variant, func(t *testing.T) {
			s := oauthpostgres.AuthorizationPreloginConfig{ActorID: "oauth-service", LookupKeys: []session.DigestKey{flowKey}, ActiveLookupKeyVersion: 1}
			switch variant {
			case "zero-key":
				s.LookupKeys[0] = session.DigestKey{}
			case "wrong-active":
				s.ActiveLookupKeyVersion++
			case "duplicate":
				s.LookupKeys = append(s.LookupKeys, flowKey)
			case "empty-actor":
				s.ActorID = ""
			}
			if out, err := oauthpostgres.NewAuthorizationPreloginStore(pool, c, keys, s); err == nil || out != nil {
				t.Fatal("incomplete trusted native selection admitted", err)
			}
		})
	}
}

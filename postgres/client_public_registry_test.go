package oauthpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func publicRegistryFixture(t *testing.T) (*Store, oauth.Client) {
	t.Helper()
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read", "identity:write"})
	if err != nil {
		t.Fatal(err)
	}
	client := oauth.Client{ID: "managed.abcdefghijklmnopqrstuw", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Resource: "https://api.example", Redirects: []string{"https://client.example/cb"}, Scopes: []string{"identity:read", "identity:write"}}
	store := &Store{config: Config{Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, MaximumDuration: time.Second, Resource: client.Resource, ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, TenantID: "tenant", Redirects: client.Redirects, Scopes: scopes}}}}
	return store, client
}

func TestCurrentPublicClientRejectsUnselectedAndMalformedIdentifiersWithoutStaticFallback(t *testing.T) {
	s, client := publicRegistryFixture(t)
	s.config.Protocol.Clients = []oauth.Client{client}
	for _, id := range []string{"", "static-client", "managed.invalid", client.ID + "x"} {
		if got, err := s.CurrentPublicClient(context.Background(), id); err != oauth.ErrInvalidClient || got.ID != "" {
			t.Fatal("invalid identifier reached native storage or static authority", err)
		}
	}
	s.config.Protocol.ManagedClients = nil
	if got, err := s.CurrentPublicClient(context.Background(), client.ID); err != oauth.ErrInvalidClient || got.ID != "" {
		t.Fatal("unselected managed registration resolved", err)
	}
}

func TestCurrentPublicClientPreservesContextFailure(t *testing.T) {
	s, client := publicRegistryFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := s.CurrentPublicClient(ctx, client.ID); !errors.Is(err, context.Canceled) || got.ID != "" {
		t.Fatal("cancellation became registration absence", err)
	}
	ctx, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if got, err := s.CurrentPublicClient(ctx, client.ID); !errors.Is(err, context.DeadlineExceeded) || got.ID != "" {
		t.Fatal("deadline became registration absence", err)
	}
}

func TestCurrentPublicRegistrationSeparatesPolicyWithdrawalFromStorageDamage(t *testing.T) {
	for _, variant := range []string{"confidential", "public", "deleted", "scopes-withdrawn", "redirect-withdrawn", "public-withdrawn", "wrong-id", "wrong-owner", "wrong-resource", "invalid-state", "zero-version", "active-version-mismatch", "deleted-version-mismatch", "invalid-json"} {
		t.Run(variant, func(t *testing.T) {
			s, client := publicRegistryFixture(t)
			id, state, version := client.ID, "active", "1"
			want := error(nil)
			switch variant {
			case "public", "public-withdrawn":
				client.Public, client.AuthenticationMethod = true, "none"
				s.config.PublicClients = true
				s.config.Protocol.ManagedClients.PublicClients = true
				if variant == "public-withdrawn" {
					s.config.PublicClients = false
					want = oauth.ErrInvalidClient
				}
			case "deleted":
				state, version, want = "deleted", "2", oauth.ErrInvalidClient
			case "scopes-withdrawn":
				s.config.Protocol.ManagedClients.Scopes, _ = oauth.NewScopeCatalog([]string{"identity:read"})
				want = oauth.ErrInvalidClient
			case "redirect-withdrawn":
				s.config.Protocol.ManagedClients.Redirects = []string{"https://client.example/other"}
				want = oauth.ErrInvalidClient
			case "wrong-id":
				client.ID = "managed.abcdefghijklmnopqrstux"
				want = oauth.ErrUnavailable
			case "wrong-owner":
				client.Owner, _ = oauth.NewPlatformOwner("other")
				want = oauth.ErrUnavailable
			case "wrong-resource":
				client.Resource = "https://other.example"
				want = oauth.ErrUnavailable
			case "invalid-state":
				state, want = "unknown", oauth.ErrUnavailable
			case "zero-version":
				version, want = "0", oauth.ErrUnavailable
			case "active-version-mismatch":
				version, want = "2", oauth.ErrUnavailable
			case "deleted-version-mismatch":
				state, version, want = "deleted", "3", oauth.ErrUnavailable
			case "invalid-json":
				want = oauth.ErrUnavailable
			}
			wire, err := json.Marshal(registrationWire(client))
			if err != nil {
				t.Fatal(err)
			}
			if variant == "invalid-json" {
				wire = []byte("{")
			}
			got, err := s.currentPublicRegistration(wire, state, version, id)
			if err != want || err == nil && (got.ID != id || got.Public != client.Public) || err != nil && got.ID != "" {
				t.Fatal("public registration classification", err)
			}
		})
	}
}

package oauthpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestBearerUserInfoDefaultDeniesWithoutDatabase(t *testing.T) {
	store := &Store{config: Config{Protocol: oauth.Config{MaximumDuration: time.Second}}}
	if out, err := store.UserInfoByBearer(context.Background(), oauth.UserInfoBearerRequest{AccessToken: "not-a-token"}); !errors.Is(err, oauth.ErrAccessDenied) || out.ClientID != "" {
		t.Fatal("default native profile must deny bearer-only reads without consulting SQL", err)
	}
}

func TestBearerUserInfoPreservesCancellationAndRejectsMalformedBearer(t *testing.T) {
	store := &Store{bearerUserInfo: true, config: Config{Protocol: oauth.Config{Clock: clock.System{}, MaximumDuration: time.Second}}}
	if out, err := store.UserInfoByBearer(context.Background(), oauth.UserInfoBearerRequest{AccessToken: "not-a-token"}); !errors.Is(err, oauth.ErrAccessDenied) || out.ClientID != "" {
		t.Fatal("malformed bearer reached SQL or returned authority", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.UserInfoByBearer(ctx, oauth.UserInfoBearerRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatal("caller cancellation was lost", err)
	}
}

func TestBearerUserInfoSelectsOnlyManagedConfidentialDefaultOpenID(t *testing.T) {
	owner, _ := oauth.NewPlatformOwner("platform")
	client := oauth.Client{ID: "managed.abcdefghijklmnopqrstuw", Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Resource: "https://api.example", Redirects: []string{"https://client.example/cb"}, Scopes: []string{"openid"}}
	store := &Store{bearerUserInfo: true, config: Config{Protocol: oauth.Config{ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, ConfidentialOIDC: true}}}}
	for _, variant := range []string{"selected", "disabled", "static", "public", "device", "resource", "additional-claims", "pairwise", "workload"} {
		t.Run(variant, func(t *testing.T) {
			candidate := client
			selected := *store
			switch variant {
			case "disabled":
				selected.bearerUserInfo = false
			case "static":
				candidate.ID = "static-web"
			case "public":
				candidate.Public, candidate.AuthenticationMethod = true, "none"
			case "device":
				candidate.DeviceAuthorization = true
			case "resource":
				candidate.Scopes = []string{"identity:read"}
			case "additional-claims":
				candidate.Scopes = []string{"openid", "email"}
			case "pairwise":
				registration, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
				if err != nil {
					t.Fatal(err)
				}
				candidate.SubjectRegistration = &registration
			case "workload":
				candidate.Workload, _ = oauth.NewWorkload("tenant", "machine", time.Minute)
			}
			if selected.bearerUserInfoClient(candidate) != (variant == "selected") {
				t.Fatal("bearer UserInfo selected an unsupported token-owner class")
			}
		})
	}
}

func TestPairwiseBearerUserInfoRequiresTheExactTrustedRegistration(t *testing.T) {
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	registered, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := oauth.NewOIDCSubjectRegistration("pairwise", "other.example", "subjects", 1)
	if err != nil {
		t.Fatal(err)
	}
	base := Store{bearerUserInfo: true, config: Config{Protocol: oauth.Config{
		ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, ConfidentialOIDC: true, PairwiseRegistrations: []oauth.OIDCSubjectRegistration{registered}},
	}}}
	selected := base
	selected.pairwiseBearerUserInfo = true
	client := oauth.Client{ID: "managed.abcdefghijklmnopqrstuw", Owner: owner, Version: 1,
		AuthenticationMethod: "client_secret_basic", Resource: "https://api.example",
		Redirects: []string{"https://client.example/cb"}, Scopes: []string{"openid"}, SubjectRegistration: &registered}
	if base.bearerUserInfoClient(client) {
		t.Fatal("the default-only selector acquired pairwise behavior")
	}
	if !selected.bearerUserInfoClient(client) {
		t.Fatal("explicit selection omitted a trusted pairwise client")
	}
	client.SubjectRegistration = &other
	if selected.bearerUserInfoClient(client) {
		t.Fatal("a client outside the configured pairwise registrations was selected")
	}
	client.SubjectRegistration = nil
	if !selected.bearerUserInfoClient(client) {
		t.Fatal("adding the pairwise profile disabled an existing default-subject client")
	}
}

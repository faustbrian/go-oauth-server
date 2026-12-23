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
	store := &Store{config: Config{Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, MaximumDuration: time.Second}}}
	if out, err := store.UserInfoByBearer(context.Background(), oauth.UserInfoBearerRequest{AccessToken: "not-a-token"}); !errors.Is(err, oauth.ErrAccessDenied) || out.ClientID != "" {
		t.Fatal("default native profile must deny bearer-only reads without consulting SQL", err)
	}
}

func TestBearerUserInfoPreservesCancellationAndRejectsMalformedBearer(t *testing.T) {
	store := &Store{bearerUserInfo: bearerUserInfoDefault, config: Config{Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Clock: clock.System{}, MaximumDuration: time.Second}}}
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
	store := &Store{bearerUserInfo: bearerUserInfoDefault, config: Config{Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, ConfidentialOIDC: true}}}}
	for _, variant := range []string{"selected", "disabled", "static", "public", "device", "resource", "additional-claims", "pairwise", "workload"} {
		t.Run(variant, func(t *testing.T) {
			candidate := client
			selected := *store
			switch variant {
			case "disabled":
				selected.bearerUserInfo = bearerUserInfoDisabled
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

func TestPublicBearerUserInfoRequiresManagedSecretlessDefaultOpenID(t *testing.T) {
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	pairwise, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	if err != nil {
		t.Fatal(err)
	}
	openid := []string{"openid"}
	client := oauth.Client{ID: "managed.abcdefghijklmnopqrstuw", Owner: owner, Version: 1,
		AuthenticationMethod: "none", Resource: "https://api.example", Public: true,
		Redirects: []string{"https://client.example/cb"}, Scopes: openid}
	for _, tc := range []struct {
		name   string
		grant  []string
		change func(*Store, *oauth.Client)
		want   bool
	}{
		{name: "public openid grant", grant: openid, want: true},
		{name: "managed public OIDC disabled", grant: openid, change: func(s *Store, _ *oauth.Client) { s.config.Protocol.ManagedClients.PublicOIDC = false }},
		{name: "old confidential selector", grant: openid, change: func(s *Store, _ *oauth.Client) { s.bearerUserInfo = bearerUserInfoDefault }},
		{name: "confidential client", grant: openid, change: func(_ *Store, c *oauth.Client) { c.Public, c.AuthenticationMethod = false, "client_secret_basic" }},
		{name: "static public client", grant: openid, change: func(_ *Store, c *oauth.Client) { c.ID = "static-web" }},
		{name: "device client", grant: openid, change: func(_ *Store, c *oauth.Client) { c.DeviceAuthorization = true }},
		{name: "pairwise client", grant: openid, change: func(_ *Store, c *oauth.Client) { c.SubjectRegistration = &pairwise }},
		{name: "nonminimal client", grant: openid, change: func(_ *Store, c *oauth.Client) { c.Scopes = []string{"email", "openid"} }},
		{name: "nonminimal grant", grant: []string{"email", "openid"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := Store{bearerUserInfo: bearerUserInfoPublic, config: Config{PublicClients: true, Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque,
				ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, PublicClients: true, PublicOIDC: true, ConfidentialOIDC: true},
			}}}
			candidate := client
			if tc.change != nil {
				tc.change(&store, &candidate)
			}
			if got := store.bearerUserInfoGrant(candidate, tc.grant); got != tc.want {
				t.Fatalf("public bearer UserInfo eligibility = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestPublicEmailBearerUserInfoRequiresSelectedPublicRegistrationAndGrant(t *testing.T) {
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	pairwise, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	if err != nil {
		t.Fatal(err)
	}
	openid := []string{"openid"}
	email := []string{"email", "openid"}
	base := oauth.Client{ID: "managed.abcdefghijklmnopqrstuw", Owner: owner, Version: 1,
		AuthenticationMethod: "none", Public: true, Resource: "https://api.example",
		Redirects: []string{"https://client.example/cb"}, Scopes: email}
	for _, tc := range []struct {
		name   string
		grant  []string
		change func(*Store, *oauth.Client)
		want   bool
	}{
		{name: "email grant for public email client", grant: email, want: true},
		{name: "narrower openid grant", grant: openid, want: true},
		{name: "retained public openid client", grant: openid, change: func(_ *Store, c *oauth.Client) { c.Scopes = openid }, want: true},
		{name: "openid client cannot claim email", grant: email, change: func(_ *Store, c *oauth.Client) { c.Scopes = openid }},
		{name: "old public selector stays openid only", grant: email, change: func(s *Store, _ *oauth.Client) { s.bearerUserInfo = bearerUserInfoPublic }},
		{name: "confidential email selector stays confidential", grant: email, change: func(s *Store, _ *oauth.Client) { s.bearerUserInfo = bearerUserInfoEmail }},
		{name: "native public selection disabled", grant: email, change: func(s *Store, _ *oauth.Client) { s.config.PublicClients = false }},
		{name: "managed public selection disabled", grant: email, change: func(s *Store, _ *oauth.Client) { s.config.Protocol.ManagedClients.PublicClients = false }},
		{name: "managed public OIDC disabled", grant: email, change: func(s *Store, _ *oauth.Client) { s.config.Protocol.ManagedClients.PublicOIDC = false }},
		{name: "confidential client", grant: email, change: func(_ *Store, c *oauth.Client) { c.Public, c.AuthenticationMethod = false, "client_secret_basic" }},
		{name: "public client with Basic", grant: email, change: func(_ *Store, c *oauth.Client) { c.AuthenticationMethod = "client_secret_basic" }},
		{name: "static public client", grant: email, change: func(_ *Store, c *oauth.Client) { c.ID = "static-web" }},
		{name: "device client", grant: email, change: func(_ *Store, c *oauth.Client) { c.DeviceAuthorization = true }},
		{name: "workload client", grant: email, change: func(_ *Store, c *oauth.Client) { c.Workload, _ = oauth.NewWorkload("tenant", "machine", time.Minute) }},
		{name: "pairwise client", grant: email, change: func(_ *Store, c *oauth.Client) { c.SubjectRegistration = &pairwise }},
		{name: "profile client", grant: openid, change: func(_ *Store, c *oauth.Client) { c.Scopes = []string{"openid", "profile"} }},
		{name: "email without openid", grant: []string{"email"}},
		{name: "profile grant", grant: []string{"openid", "profile"}},
		{name: "email and profile grant", grant: []string{"email", "openid", "profile"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := Store{bearerUserInfo: bearerUserInfoPublicEmail, config: Config{PublicClients: true, Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque,
				ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, PublicClients: true, PublicOIDC: true, PublicOIDCScopes: email, ConfidentialOIDC: true, ConfidentialOIDCScopes: email},
			}}}
			client := base
			if tc.change != nil {
				tc.change(&store, &client)
			}
			if got := store.bearerUserInfoGrant(client, tc.grant); got != tc.want {
				t.Fatalf("public email bearer UserInfo eligibility = %t, want %t", got, tc.want)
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
	base := Store{bearerUserInfo: bearerUserInfoDefault, config: Config{Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque,
		ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, ConfidentialOIDC: true, PairwiseRegistrations: []oauth.OIDCSubjectRegistration{registered}},
	}}}
	selected := base
	selected.bearerUserInfo = bearerUserInfoPairwise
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

func TestEmailBearerUserInfoRequiresTheSelectedRegistrationAndGrant(t *testing.T) {
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	registration, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	if err != nil {
		t.Fatal(err)
	}
	openid := []string{"openid"}
	email := []string{"email", "openid"}
	base := oauth.Client{ID: "managed.abcdefghijklmnopqrstuw", Owner: owner, Version: 1,
		AuthenticationMethod: "client_secret_basic", Resource: "https://api.example",
		Redirects: []string{"https://client.example/cb"}, Scopes: email}
	selected := Store{bearerUserInfo: bearerUserInfoEmail, config: Config{Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque,
		ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, ConfidentialOIDC: true, ConfidentialOIDCScopes: email},
	}}}
	for _, tc := range []struct {
		name   string
		grant  []string
		change func(*Store, *oauth.Client)
		want   bool
	}{
		{name: "email grant for email client", grant: email, want: true},
		{name: "narrower openid grant for email client", grant: openid, want: true},
		{name: "retained openid client", grant: openid, change: func(_ *Store, c *oauth.Client) { c.Scopes = openid }, want: true},
		{name: "openid client cannot claim email", grant: email, change: func(_ *Store, c *oauth.Client) { c.Scopes = openid }},
		{name: "email grant outside explicit selection", grant: email, change: func(s *Store, _ *oauth.Client) { s.bearerUserInfo = bearerUserInfoDefault }},
		{name: "pairwise and email do not combine", grant: email, change: func(_ *Store, c *oauth.Client) { c.SubjectRegistration = &registration }},
		{name: "profile grant stays unselected", grant: []string{"openid", "profile"}},
		{name: "email without openid stays unselected", grant: []string{"email"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, client := selected, base
			if tc.change != nil {
				tc.change(&s, &client)
			}
			if got := s.bearerUserInfoGrant(client, tc.grant); got != tc.want {
				t.Fatalf("bearer UserInfo eligibility = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestProfileBearerUserInfoRequiresTheSelectedRegistrationAndGrant(t *testing.T) {
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	subject, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"openid", "profile"}
	openid := []string{"openid"}
	client := oauth.Client{ID: "managed.abcdefghijklmnopqrstuw", Owner: owner, Version: 1,
		AuthenticationMethod: "client_secret_basic", Resource: "https://api.example", Scopes: scopes}
	store := Store{bearerUserInfo: bearerUserInfoName, config: Config{Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque,
		ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, ConfidentialOIDC: true, ConfidentialOIDCScopes: scopes},
	}}}
	for _, tc := range []struct {
		name   string
		grant  []string
		change func(*Store, *oauth.Client)
		want   bool
	}{
		{name: "profile grant for profile client", grant: scopes, want: true},
		{name: "narrower openid grant", grant: openid, want: true},
		{name: "retained openid client", grant: openid, change: func(_ *Store, c *oauth.Client) { c.Scopes = openid }, want: true},
		{name: "openid client cannot claim profile", grant: scopes, change: func(_ *Store, c *oauth.Client) { c.Scopes = openid }},
		{name: "email selector does not acquire profile", grant: scopes, change: func(s *Store, _ *oauth.Client) { s.bearerUserInfo = bearerUserInfoEmail }},
		{name: "pairwise and profile do not combine", grant: scopes, change: func(_ *Store, c *oauth.Client) { c.SubjectRegistration = &subject }},
		{name: "email and profile do not combine", grant: []string{"email", "openid", "profile"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := store, client
			if tc.change != nil {
				tc.change(&s, &c)
			}
			if got := s.bearerUserInfoGrant(c, tc.grant); got != tc.want {
				t.Fatalf("bearer UserInfo eligibility = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestPublicProfileBearerUserInfoRequiresSelectedPublicRegistrationAndGrant(t *testing.T) {
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	pairwise, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	if err != nil {
		t.Fatal(err)
	}
	openid := []string{"openid"}
	profile := []string{"openid", "profile"}
	base := oauth.Client{ID: "managed.abcdefghijklmnopqrstuw", Owner: owner, Version: 1,
		AuthenticationMethod: "none", Public: true, Resource: "https://api.example",
		Redirects: []string{"https://client.example/cb"}, Scopes: profile}
	for _, tc := range []struct {
		name   string
		grant  []string
		change func(*Store, *oauth.Client)
		want   bool
	}{
		{name: "profile grant for public profile client", grant: profile, want: true},
		{name: "narrower openid grant", grant: openid, want: true},
		{name: "retained public openid client", grant: openid, change: func(_ *Store, c *oauth.Client) { c.Scopes = openid }, want: true},
		{name: "openid client cannot claim profile", grant: profile, change: func(_ *Store, c *oauth.Client) { c.Scopes = openid }},
		{name: "old public selector stays openid only", grant: profile, change: func(s *Store, _ *oauth.Client) { s.bearerUserInfo = bearerUserInfoPublic }},
		{name: "public email selector stays email only", grant: profile, change: func(s *Store, _ *oauth.Client) { s.bearerUserInfo = bearerUserInfoPublicEmail }},
		{name: "confidential profile selector stays confidential", grant: profile, change: func(s *Store, _ *oauth.Client) { s.bearerUserInfo = bearerUserInfoName }},
		{name: "native public selection disabled", grant: profile, change: func(s *Store, _ *oauth.Client) { s.config.PublicClients = false }},
		{name: "managed public clients disabled", grant: profile, change: func(s *Store, _ *oauth.Client) { s.config.Protocol.ManagedClients.PublicClients = false }},
		{name: "managed public OIDC disabled", grant: profile, change: func(s *Store, _ *oauth.Client) { s.config.Protocol.ManagedClients.PublicOIDC = false }},
		{name: "confidential registration", grant: profile, change: func(_ *Store, c *oauth.Client) { c.Public, c.AuthenticationMethod = false, "client_secret_basic" }},
		{name: "public registration with Basic", grant: profile, change: func(_ *Store, c *oauth.Client) { c.AuthenticationMethod = "client_secret_basic" }},
		{name: "static public registration", grant: profile, change: func(_ *Store, c *oauth.Client) { c.ID = "static-web" }},
		{name: "pairwise registration", grant: profile, change: func(_ *Store, c *oauth.Client) { c.SubjectRegistration = &pairwise }},
		{name: "device registration", grant: profile, change: func(_ *Store, c *oauth.Client) { c.DeviceAuthorization = true }},
		{name: "workload registration", grant: profile, change: func(_ *Store, c *oauth.Client) { c.Workload, _ = oauth.NewWorkload("tenant", "machine", time.Minute) }},
		{name: "mixed claim registration", grant: profile, change: func(_ *Store, c *oauth.Client) { c.Scopes = []string{"email", "openid", "profile"} }},
		{name: "mixed claim grant", grant: []string{"email", "openid", "profile"}},
		{name: "profile without openid", grant: []string{"profile"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := Store{bearerUserInfo: bearerUserInfoPublicName, config: Config{PublicClients: true, Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque,
				ManagedClients: &oauth.ManagedClientPolicy{Owner: owner, PublicClients: true, PublicOIDC: true, PublicOIDCScopes: profile},
			}}}
			client := base
			if tc.change != nil {
				tc.change(&store, &client)
			}
			if got := store.bearerUserInfoGrant(client, tc.grant); got != tc.want {
				t.Fatalf("public profile bearer UserInfo eligibility = %t, want %t", got, tc.want)
			}
		})
	}
}

package oauthserver_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func TestManagedConfidentialEmailSeparatelySelectedAdmission(t *testing.T) {
	c := coreConfig(t, time.Now())
	c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
	client := c.Clients[0]
	policy := &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: client.Redirects, Scopes: c.Scopes, ConfidentialOIDC: true}
	c.ManagedClients = policy
	if policy.AllowsRegistration(false, false, []string{"openid", "email"}, nil) {
		t.Fatal("original confidential openid selection also selected email")
	}
	policy.ConfidentialOIDCScopes = []string{"openid", "email"}
	validated, err := c.Validated()
	if err != nil {
		t.Fatal("selected confidential email startup failed", err)
	}
	if !validated.ManagedClients.AllowsRegistration(false, false, []string{"openid", "email"}, nil) {
		t.Fatal("selected confidential email registration remains unavailable")
	}
}

func TestManagedConfidentialEmailSafePageRetainsRegistration(t *testing.T) {
	client := coreConfig(t, time.Now()).Clients[0]
	client.ID = "managed.abcdefghijklmnopqrstuw"
	client.Public, client.AuthenticationMethod = false, "client_secret_basic"
	client.Scopes = []string{"email", "openid"}
	page, err := oauth.NewClientListPage([]oauth.Client{client})
	if err != nil {
		t.Fatal("safe metadata rejected confidential email registration", err)
	}
	items := page.Items()
	if len(items) != 1 || items[0].Public || items[0].AuthenticationMethod != "client_secret_basic" || items[0].SubjectRegistration != nil || !slices.Equal(items[0].Scopes, client.Scopes) {
		t.Fatal("safe metadata changed confidential email class or scopes")
	}
	items[0].Scopes[0] = "phone"
	if !slices.Equal(page.Items()[0].Scopes, client.Scopes) {
		t.Fatal("safe confidential email metadata aliases returned scopes")
	}
}

func TestManagedConfidentialEmailRetainsExactCeilingAndClass(t *testing.T) {
	c := coreConfig(t, time.Now())
	c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "profile", "email", "phone"})
	client := c.Clients[0]
	policy := &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: client.Redirects, Scopes: c.Scopes, ConfidentialOIDC: true, ConfidentialOIDCScopes: []string{"openid", "email"}, PublicClients: true, PublicOIDC: true, DeviceAuthorization: true}
	c.ManagedClients = policy
	validated, err := c.Validated()
	if err != nil {
		t.Fatal(err)
	}
	policy.ConfidentialOIDCScopes[0] = "profile"
	selected := validated.ManagedClients
	if !slices.Equal(selected.ConfidentialOIDCScopes, []string{"email", "openid"}) || !slices.Equal(selected.Scopes.Scopes(), c.Scopes.Scopes()) || len(selected.PublicOIDCScopes) != 0 {
		t.Fatal("email ceiling was not canonical/copied or changed another scope owner")
	}
	for _, tc := range []struct {
		name           string
		public, device bool
		scopes         []string
		allowed        bool
	}{
		{"email", false, false, []string{"openid", "email"}, true},
		{"original-openid", false, false, []string{"openid"}, true},
		{"original-oauth", false, false, []string{"identity:read"}, true},
		{"public-openid", true, false, []string{"openid"}, true},
		{"public-email", true, false, []string{"openid", "email"}, false},
		{"profile", false, false, []string{"openid", "profile"}, false},
		{"combined-claims", false, false, []string{"openid", "profile", "email"}, false},
		{"phone", false, false, []string{"openid", "phone"}, false},
		{"device", false, true, []string{"openid", "email"}, false},
		{"without-openid", false, false, []string{"email"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if selected.AllowsRegistration(tc.public, tc.device, tc.scopes, nil) != tc.allowed {
				t.Fatal("confidential email escaped its exact ceiling/class")
			}
		})
	}
	registration, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	selected.PairwiseRegistrations = []oauth.OIDCSubjectRegistration{registration}
	if selected.AllowsRegistration(false, false, []string{"openid", "email"}, &registration) || !selected.AllowsRegistration(false, false, []string{"openid"}, &registration) {
		t.Fatal("confidential email changed pairwise openid-only admission")
	}
	selected.PublicOIDCScopes = []string{"openid", "profile", "email", "phone"}
	if !selected.AllowsRegistration(true, false, selected.PublicOIDCScopes, nil) || selected.AllowsRegistration(false, false, selected.PublicOIDCScopes, nil) {
		t.Fatal("email selection changed independent public-claims policy")
	}
	selected.ConfidentialOIDCUpdates = true
	client.Public, client.AuthenticationMethod, client.Scopes = false, "client_secret_basic", []string{"email", "openid"}
	if selected.AllowsMetadataReplacement(client, client.Scopes) || selected.AllowsMetadataReplacement(client, []string{"openid"}) {
		t.Fatal("email creation selected excluded confidential claims metadata updates")
	}
	selected.ConfidentialOIDCScopes = []string{"openid", "phone"}
	client.Scopes = selected.ConfidentialOIDCScopes
	if selected.AllowsMetadataReplacement(client, client.Scopes) || selected.AllowsMetadataReplacement(client, []string{"openid"}) {
		t.Fatal("selecting phone creation enabled confidential phone metadata updates")
	}
}

func TestManagedConfidentialEmailUnsupportedCeilingsFailConstruction(t *testing.T) {
	for _, variant := range []string{"without-confidential", "without-openid", "duplicate", "combined-claims", "combined-phone-claims", "outside-global"} {
		t.Run(variant, func(t *testing.T) {
			c := coreConfig(t, time.Now())
			c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "profile", "email", "phone"})
			client := c.Clients[0]
			policy := &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: client.Redirects, Scopes: c.Scopes, ConfidentialOIDC: true, ConfidentialOIDCScopes: []string{"openid", "email"}}
			c.ManagedClients = policy
			switch variant {
			case "without-confidential":
				policy.ConfidentialOIDC = false
			case "without-openid":
				policy.ConfidentialOIDCScopes = []string{"email"}
			case "duplicate":
				policy.ConfidentialOIDCScopes = []string{"openid", "email", "email"}
			case "combined-claims":
				policy.ConfidentialOIDCScopes = []string{"openid", "profile", "email"}
			case "combined-phone-claims":
				policy.ConfidentialOIDCScopes = []string{"openid", "email", "phone"}
			case "outside-global":
				c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "profile"})
			}
			if _, err := c.Validated(); !errors.Is(err, oauth.ErrInvalidRequest) {
				t.Fatal("unsupported confidential email ceiling constructed", err)
			}
		})
	}
}

package oauthserver_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func TestManagedConfidentialProfileSeparatelySelectedAdmission(t *testing.T) {
	c := coreConfig(t, time.Now())
	c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "profile"})
	client := c.Clients[0]
	policy := &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: client.Redirects, Scopes: c.Scopes, ConfidentialOIDC: true}
	c.ManagedClients = policy
	if policy.AllowsRegistration(false, false, []string{"openid", "profile"}, nil) {
		t.Fatal("original confidential openid selection also selected profile")
	}
	// Startup JSON configuration must select the confidential ceiling separately
	// from the already supported public account-claims ceiling.
	if err := json.Unmarshal([]byte(`{"ConfidentialOIDCScopes":["profile","openid"]}`), policy); err != nil {
		t.Fatal(err)
	}
	validated, err := c.Validated()
	if err != nil {
		t.Fatal("selected confidential profile startup failed", err)
	}
	if !validated.ManagedClients.AllowsRegistration(false, false, []string{"openid", "profile"}, nil) {
		t.Fatal("selected confidential profile registration remains unavailable")
	}
}

func TestManagedConfidentialProfileCeilingCopiesAndPreservesDefaultBytes(t *testing.T) {
	c := coreConfig(t, time.Now())
	c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "profile", "email", "phone"})
	client := c.Clients[0]
	policy := &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: client.Redirects, Scopes: c.Scopes, ConfidentialOIDC: true}
	c.ManagedClients = policy
	wire, err := json.Marshal(policy)
	const original = `{"Owner":{},"TenantID":"tenant","Redirects":["https://client.example/cb"],"PostLogoutRedirects":null,"Scopes":{},"ConfidentialOIDC":true,"DeviceAuthorization":false}`
	if err != nil || string(wire) != original {
		t.Fatal("omitted confidential scope selection changed original policy bytes", err)
	}
	policy.ConfidentialOIDCScopes = []string{"profile", "openid"}
	validated, err := c.Validated()
	if err != nil {
		t.Fatal(err)
	}
	policy.ConfidentialOIDCScopes[0] = "email"
	if !slices.Equal(validated.ManagedClients.ConfidentialOIDCScopes, []string{"openid", "profile"}) || !slices.Equal(validated.ManagedClients.Scopes.Scopes(), c.Scopes.Scopes()) || len(validated.ManagedClients.PublicOIDCScopes) != 0 {
		t.Fatal("confidential scope ceiling was not canonical/copied or altered other ceilings")
	}
}

func TestManagedConfidentialProfileRetainsExactRegistrationClass(t *testing.T) {
	c := coreConfig(t, time.Now())
	c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "profile", "email", "phone"})
	client := c.Clients[0]
	c.ManagedClients = &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: client.Redirects, Scopes: c.Scopes, ConfidentialOIDC: true, ConfidentialOIDCScopes: []string{"openid", "profile"}, PublicClients: true, PublicOIDC: true, DeviceAuthorization: true}
	validated, err := c.Validated()
	if err != nil {
		t.Fatal(err)
	}
	policy := validated.ManagedClients
	for _, tc := range []struct {
		name           string
		public, device bool
		scopes         []string
		allowed        bool
	}{
		{"profile", false, false, []string{"openid", "profile"}, true},
		{"original-openid", false, false, []string{"openid"}, true},
		{"original-oauth", false, false, []string{"identity:read"}, true},
		{"public-openid", true, false, []string{"openid"}, true},
		{"public-profile", true, false, []string{"openid", "profile"}, false},
		{"device", false, true, []string{"openid", "profile"}, false},
		{"missing-openid", false, false, []string{"profile"}, false},
		{"email", false, false, []string{"openid", "email"}, false},
		{"phone", false, false, []string{"openid", "phone"}, false},
		{"mixed-oauth", false, false, []string{"openid", "profile", "identity:read"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if policy.AllowsRegistration(tc.public, tc.device, tc.scopes, nil) != tc.allowed {
				t.Fatal("confidential profile changed another registration class")
			}
		})
	}
	registration, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	policy.PairwiseRegistrations = []oauth.OIDCSubjectRegistration{registration}
	if policy.AllowsRegistration(false, false, []string{"openid", "profile"}, &registration) {
		t.Fatal("confidential profile selected pairwise claims")
	}
	if !policy.AllowsRegistration(false, false, []string{"openid"}, &registration) {
		t.Fatal("confidential profile disabled existing pairwise openid selection")
	}
	policy.PublicOIDCScopes = []string{"openid", "profile", "email", "phone"}
	if !policy.AllowsRegistration(true, false, policy.PublicOIDCScopes, nil) || policy.AllowsRegistration(false, false, policy.PublicOIDCScopes, nil) {
		t.Fatal("independent public claim ceiling changed confidential admission")
	}
	client.Public, client.AuthenticationMethod, client.Scopes = false, "client_secret_basic", []string{"openid", "profile"}
	policy.ConfidentialOIDCUpdates = true
	if policy.AllowsMetadataReplacement(client, []string{"openid"}) || policy.AllowsMetadataReplacement(client, client.Scopes) {
		t.Fatal("confidential profile creation selected excluded metadata replacement")
	}
	policy.ConfidentialOIDCScopes = []string{"openid", "phone"}
	client.Scopes = policy.ConfidentialOIDCScopes
	if policy.AllowsMetadataReplacement(client, []string{"openid"}) || policy.AllowsMetadataReplacement(client, client.Scopes) {
		t.Fatal("selecting phone creation enabled confidential phone metadata updates")
	}
}

func TestManagedConfidentialProfileUnsupportedCeilingsFailConstruction(t *testing.T) {
	for _, variant := range []string{"without-confidential", "without-openid", "duplicate", "combined-claims", "combined-phone-claims", "mixed-oauth", "outside-global"} {
		t.Run(variant, func(t *testing.T) {
			c := coreConfig(t, time.Now())
			c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid", "profile", "email", "phone"})
			client := c.Clients[0]
			policy := &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: client.Redirects, Scopes: c.Scopes, ConfidentialOIDC: true, ConfidentialOIDCScopes: []string{"openid", "profile"}}
			c.ManagedClients = policy
			switch variant {
			case "without-confidential":
				policy.ConfidentialOIDC = false
			case "without-openid":
				policy.ConfidentialOIDCScopes = []string{"profile"}
			case "duplicate":
				policy.ConfidentialOIDCScopes = []string{"openid", "profile", "profile"}
			case "combined-claims":
				policy.ConfidentialOIDCScopes = []string{"openid", "profile", "email"}
			case "combined-phone-claims":
				policy.ConfidentialOIDCScopes = []string{"openid", "profile", "phone"}
			case "mixed-oauth":
				policy.ConfidentialOIDCScopes = []string{"openid", "identity:read"}
			case "outside-global":
				c.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid"})
			}
			if _, err := c.Validated(); !errors.Is(err, oauth.ErrInvalidRequest) {
				t.Fatal("unsupported confidential profile ceiling constructed", err)
			}
		})
	}
}

func TestManagedConfidentialProfileSafePageRetainsRegistration(t *testing.T) {
	client := coreConfig(t, time.Now()).Clients[0]
	client.ID = "managed.abcdefghijklmnopqrstuw"
	client.Public, client.AuthenticationMethod = false, "client_secret_basic"
	client.Scopes = []string{"openid", "profile"}
	page, err := oauth.NewClientListPage([]oauth.Client{client})
	if err != nil {
		t.Fatal("safe metadata rejected confidential profile registration", err)
	}
	items := page.Items()
	if len(items) != 1 || items[0].Public || items[0].AuthenticationMethod != "client_secret_basic" || items[0].SubjectRegistration != nil || len(items[0].Scopes) != 2 {
		t.Fatal("safe metadata changed confidential profile class")
	}
	items[0].Scopes[0] = "email"
	if page.Items()[0].Scopes[0] != "openid" {
		t.Fatal("safe confidential profile metadata aliases returned scopes")
	}
}

package oauthpostgres

import "testing"

func TestDeviceConsentBindingRequiresExactNativeAuthority(t *testing.T) {
	grant := grantRecord{Tenant: "tenant", User: "subject", ClientID: "screen", ClientVersion: 3, ClientFingerprint: [32]byte{1}, Scopes: []string{"identity:read"}}
	binding := DeviceIssuanceConsent{ID: "consent", Version: 5, Generation: 2}
	consent := consentRecord{ID: "consent", Tenant: grant.Tenant, User: grant.User, ClientID: grant.ClientID, ClientVersion: grant.ClientVersion, Fingerprint: grant.ClientFingerprint, Scopes: []string{"identity:read"}, State: "active", Version: 5, Generation: 2}
	if !deviceConsentBoundToGrant(consent, grant, binding, false) {
		t.Fatal("original active consent was not admitted")
	}
	for name, change := range map[string]func(*consentRecord){
		"subject":            func(c *consentRecord) { c.User = "other" },
		"tenant":             func(c *consentRecord) { c.Tenant = "other" },
		"client":             func(c *consentRecord) { c.ClientID = "other" },
		"client-version":     func(c *consentRecord) { c.ClientVersion++ },
		"client-fingerprint": func(c *consentRecord) { c.Fingerprint[0]++ },
		"consent-id":         func(c *consentRecord) { c.ID = "other" },
		"consent-version":    func(c *consentRecord) { c.Version++ },
		"consent-generation": func(c *consentRecord) { c.Generation++ },
		"withdrawn":          func(c *consentRecord) { c.State = "revoked" },
		"scope":              func(c *consentRecord) { c.Scopes = []string{"identity:write"} },
		"broader-scope":      func(c *consentRecord) { c.Scopes = []string{"identity:read", "identity:write"} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := consent
			change(&changed)
			if deviceConsentBoundToGrant(changed, grant, binding, false) {
				t.Fatal("changed native consent crossed original binding")
			}
		})
	}
	consent.Version++
	if !deviceConsentBoundToGrant(consent, grant, binding, true) {
		t.Fatal("this device's explicit approval did not retain the same consent epoch")
	}
	consent.Version++
	if deviceConsentBoundToGrant(consent, grant, binding, true) {
		t.Fatal("another approval silently renewed the original consent binding")
	}
}

package oauthpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

func organizationKeyedUnitFixture(t *testing.T) (*Store, oauth.Client, oauth.TokenRequest) {
	t.Helper()
	configuration, err := apikey.NewConfiguration(apikey.ConfigurationSpec{ID: "selected-modern", Revision: 1, State: apikey.ConfigurationActive,
		Issuer: "https://issuer.example", Environment: "test", Audience: "https://resource.example", PermissionReduction: apikey.PermissionReductionNarrow,
		MaximumLifetime: 90 * 24 * time.Hour, MaximumRead: 4 * time.Second, ClockUncertainty: time.Millisecond, DecisionRaceBudget: time.Millisecond,
		Quota: apikey.QuotaUnlimited, Cache: apikey.CacheDisabled})
	if err != nil {
		t.Fatal(err)
	}
	s := &Store{organizationAPIKeyID: "organization-a", modernKeyedExchange: true, config: Config{IntentKey: [32]byte{1},
		Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, APIKeyExchange: &oauth.APIKeyExchangePolicy{}, MaximumDuration: time.Second}, APIKeyExchange: &APIKeyExchangeConfig{
			TenantID: "tenant-a", Configuration: configuration, Source: &apikeypg.Service{}, ClientPolicyNamespace: "client-authority"}}}
	c := oauth.Client{ID: "basic-caller", Version: 1}
	r := oauth.TokenRequest{SubjectTokenType: oauth.APIKeyTokenType, SubjectToken: "bounded-test-source", Resource: "https://resource.example", Scopes: []string{"identity:read"}, Network: "192.0.2.1"}
	return s, c, r
}

func TestModernOrganizationClientReadinessRejectsUnselectedAndPreservesCancellation(t *testing.T) {
	s, _, _ := organizationKeyedUnitFixture(t)
	if err := s.CheckModernOrganizationAPIKeyExchangeClient(nil, "basic-caller"); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("nil readiness context accepted", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.CheckModernOrganizationAPIKeyExchangeClient(ctx, "basic-caller"); !errors.Is(err, context.Canceled) {
		t.Fatal("organization readiness hid cancellation", err)
	}
	if err := s.CheckModernOrganizationAPIKeyExchangeClient(context.Background(), "unknown-client"); !errors.Is(err, oauth.ErrInvalidClient) {
		t.Fatal("organization readiness accepted an unknown client", err)
	}
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	s.config.Protocol.Clients = []oauth.Client{{ID: "non-key-client", AuthenticationMethod: "client_secret_basic", Resource: "https://resource.example",
		Owner: owner, Version: 1, Redirects: []string{"https://client.example/cb"}, Scopes: []string{"identity:read"}}}
	if err := s.CheckModernOrganizationAPIKeyExchangeClient(context.Background(), "non-key-client"); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("organization readiness selected a different client profile", err)
	}
	if err := s.CheckModernUserAPIKeyExchangeClient(context.Background(), "non-key-client"); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("USER readiness selected an organization store", err)
	}
	s.organizationAPIKeyID = ""
	if err := s.CheckModernOrganizationAPIKeyExchangeClient(context.Background(), "non-key-client"); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("organization readiness selected a USER store", err)
	}
}

func TestModernOrganizationKeyedSelectionKeepsUSERSeparate(t *testing.T) {
	s, _, _ := organizationKeyedUnitFixture(t)
	if !s.ModernOrganizationAPIKeyExchangeEnabled() || !s.ModernOrganizationAPIKeyExchangeRecoveryEnabled() || s.ModernUserAPIKeyExchangeEnabled() || s.ModernUserAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("modern organization native selection leaked into USER custody")
	}
	s.modernKeyedExchange = false
	if !s.ModernOrganizationAPIKeyExchangeEnabled() || s.ModernOrganizationAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("organization profile alone claimed request-key coordinator support")
	}
	s.modernKeyedExchange = true
	s.organizationAPIKeyID = ""
	if s.ModernOrganizationAPIKeyExchangeEnabled() || s.ModernOrganizationAPIKeyExchangeRecoveryEnabled() || !s.ModernUserAPIKeyExchangeEnabled() || !s.ModernUserAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("USER source selected organization transport or lost existing capability")
	}
	var absent *Store
	if absent.ModernOrganizationAPIKeyExchangeEnabled() || absent.ModernOrganizationAPIKeyExchangeRecoveryEnabled() || absent.ModernUserAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("nil store selected a native source")
	}
	for _, mutate := range []func(*Store){
		func(s *Store) { s.config.APIKeyExchange = nil },
		func(s *Store) { s.config.APIKeyExchange.Source = nil },
		func(s *Store) { s.config.Protocol.APIKeyExchange = nil },
		func(s *Store) { s.config.Protocol.APIKeyExchange.LegacySHA256 = true },
	} {
		s, _, _ := organizationKeyedUnitFixture(t)
		mutate(s)
		if s.ModernOrganizationAPIKeyExchangeEnabled() || s.ModernOrganizationAPIKeyExchangeRecoveryEnabled() {
			t.Fatal("unselected source claimed organization recovery")
		}
	}
}

func TestModernOrganizationKeyedEntryRejectsUnselectedAndCallerCommands(t *testing.T) {
	s, _, _ := organizationKeyedUnitFixture(t)
	key, err := identity.NewIdempotencyKey([]byte("organization-operation"))
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []oauth.TokenCommand{{}, {Request: oauth.TokenRequest{CommandID: commandID}}} {
		if _, err := s.ExchangeModernOrganizationAPIKeyAccessKeyed(context.Background(), command, identity.IdempotencyKey{}); !errors.Is(err, oauth.ErrInvalidRequest) {
			t.Fatal("empty operation key accepted", err)
		}
	}
	if _, err := s.ExchangeModernOrganizationAPIKeyAccessKeyed(context.Background(), oauth.TokenCommand{Request: oauth.TokenRequest{CommandID: commandID}}, key); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("caller command reached organization token owner", err)
	}
	if _, err := s.ExchangeModernUserAPIKeyAccessKeyed(context.Background(), oauth.TokenCommand{}, key); !errors.Is(err, oauth.ErrUnsupportedGrant) {
		t.Fatal("USER operation selected organization store", err)
	}
	s.organizationAPIKeyID = ""
	if _, err := s.ExchangeModernOrganizationAPIKeyAccessKeyed(context.Background(), oauth.TokenCommand{}, key); !errors.Is(err, oauth.ErrUnsupportedGrant) {
		t.Fatal("organization operation selected USER store", err)
	}
}

func TestModernAPIKeyRequestCommitmentPreservesPublishedUSERBytes(t *testing.T) {
	s, client, request := organizationKeyedUnitFixture(t)
	s.organizationAPIKeyID = ""
	// Frame the released USER contract independently of the shared helper.
	values := []string{"keyed-modern-user-api-key-exchange-v1", "basic-caller", "1", "client-authority", "selected-modern", "1",
		"https://issuer.example", "test", "https://resource.example", oauth.APIKeyTokenType, "bounded-test-source", "https://resource.example", "", "", "identity:read", "192.0.2.1"}
	mac := hmac.New(sha256.New, s.config.IntentKey[:])
	_, _ = mac.Write([]byte("oauth-caller-intent-v1\x00"))
	for _, value := range values {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = mac.Write(size[:])
		_, _ = mac.Write([]byte(value))
	}
	var published [32]byte
	copy(published[:], mac.Sum(nil))
	if s.modernAPIKeyExchangeRequestCommitment(client, request) != published {
		t.Fatal("existing USER request keys no longer address their original intent")
	}
	s.organizationAPIKeyID = "organization-a"
	if s.modernAPIKeyExchangeRequestCommitment(client, request) == published {
		t.Fatal("organization source reused the USER intent domain")
	}
}

func TestOrganizationAPIKeyRequestCommitmentBindsExactOwnerCallerAndIntent(t *testing.T) {
	for _, name := range []string{"organization", "tenant", "caller", "caller-version", "configuration", "configuration-revision", "policy-namespace", "source", "source-type", "resource", "audience", "requested-token-type", "scopes", "network"} {
		t.Run(name, func(t *testing.T) {
			s, client, request := organizationKeyedUnitFixture(t)
			original := s.modernAPIKeyExchangeRequestCommitment(client, request)
			switch name {
			case "organization":
				s.organizationAPIKeyID = "organization-b"
			case "tenant":
				s.config.APIKeyExchange.TenantID = "tenant-b"
			case "caller":
				client.ID = "other-caller"
			case "caller-version":
				client.Version++
			case "configuration", "configuration-revision":
				spec := s.config.APIKeyExchange.Configuration.Spec()
				if name == "configuration" {
					spec.ID = "other-configuration"
				} else {
					spec.Revision++
				}
				var err error
				s.config.APIKeyExchange.Configuration, err = apikey.NewConfiguration(spec)
				if err != nil {
					t.Fatal(err)
				}
			case "policy-namespace":
				s.config.APIKeyExchange.ClientPolicyNamespace = "other-namespace"
			case "source":
				request.SubjectToken = "other-source"
			case "source-type":
				request.SubjectTokenType = oauth.AccessTokenType
			case "resource":
				request.Resource = "https://other.example"
			case "audience":
				request.Resource, request.Audience = "", request.Resource
			case "requested-token-type":
				request.RequestedTokenType = oauth.AccessTokenType
			case "scopes":
				request.Scopes = []string{"identity:write"}
			case "network":
				request.Network = "192.0.2.2"
			}
			if s.modernAPIKeyExchangeRequestCommitment(client, request) == original {
				t.Fatal("different organization/caller/request could reuse original command")
			}
		})
	}
}

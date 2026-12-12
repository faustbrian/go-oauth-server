package oauthpostgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	oauth "github.com/faustbrian/go-oauth-server"
)

type legacyUserKeyedStore interface {
	LegacyUserAPIKeyExchangeEnabled() bool
	LegacyUserAPIKeyExchangeRecoveryEnabled() bool
	ExchangeLegacyUserAPIKeyAccessKeyed(context.Context, oauth.TokenCommand, identity.IdempotencyKey) (oauth.TokenResult, error)
}

func legacyKeyedUnitFixture(t *testing.T) (*Store, legacyUserKeyedStore, oauth.Client, oauth.TokenRequest) {
	t.Helper()
	s, client, request := organizationKeyedUnitFixture(t)
	s.organizationAPIKeyID = ""
	spec := s.config.APIKeyExchange.Configuration.Spec()
	spec.ID, spec.Algorithm, spec.State = "selected-legacy", apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly
	spec.AllowLegacyNoExpiry = true
	var err error
	s.config.APIKeyExchange.Configuration, err = apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	s.config.Protocol.APIKeyExchange.LegacySHA256 = true
	s.legacyKeyedExchange = true
	selected, ok := any(s).(legacyUserKeyedStore)
	if !ok {
		t.Fatal("native legacy USER store does not expose selected keyed exchange")
	}
	return s, selected, client, request
}

func TestLegacyUSERKeyedSelectionKeepsModernAndOrganizationSeparate(t *testing.T) {
	var absent *Store
	selectedAbsent, ok := any(absent).(legacyUserKeyedStore)
	if !ok || selectedAbsent.LegacyUserAPIKeyExchangeEnabled() || selectedAbsent.LegacyUserAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("nil store selected legacy USER custody")
	}
	s, selected, _, _ := legacyKeyedUnitFixture(t)
	if !selected.LegacyUserAPIKeyExchangeEnabled() || !selected.LegacyUserAPIKeyExchangeRecoveryEnabled() || s.ModernUserAPIKeyExchangeEnabled() || s.ModernOrganizationAPIKeyExchangeEnabled() {
		t.Fatal("legacy USER source was not selected independently")
	}
	for _, mutate := range []func(*Store){
		func(s *Store) { s.organizationAPIKeyID = "organization-a" },
		func(s *Store) { s.config.APIKeyExchange = nil },
		func(s *Store) { s.config.APIKeyExchange.Source = nil },
		func(s *Store) { s.config.Protocol.APIKeyExchange = nil },
		func(s *Store) { s.config.Protocol.APIKeyExchange.LegacySHA256 = false },
	} {
		s, selected, _, _ := legacyKeyedUnitFixture(t)
		mutate(s)
		if selected.LegacyUserAPIKeyExchangeEnabled() || selected.LegacyUserAPIKeyExchangeRecoveryEnabled() {
			t.Fatal("unselected legacy owner retained keyed capability")
		}
	}
	s.legacyKeyedExchange = false
	if !selected.LegacyUserAPIKeyExchangeEnabled() || selected.LegacyUserAPIKeyExchangeRecoveryEnabled() {
		t.Fatal("legacy selection alone claimed native request-key custody")
	}
}

func TestLegacyUSERKeyedCommitmentBindsExactSourceTenantAndIntent(t *testing.T) {
	for _, field := range []string{"caller", "caller-version", "tenant", "configuration", "configuration-revision", "policy-namespace", "source", "source-type", "resource", "audience", "requested-token-type", "scope", "network", "absent-expiry"} {
		t.Run(field, func(t *testing.T) {
			s, _, client, request := legacyKeyedUnitFixture(t)
			// The legacy owner accepts exact bytes, not printable-token syntax.
			request.SubjectToken = "\x00\xff" + strings.Repeat("B", 4094)
			original := s.legacyAPIKeyExchangeRequestCommitment(client, request)
			if original == s.modernAPIKeyExchangeRequestCommitment(client, request) {
				t.Fatal("legacy request reused the published modern USER intent domain")
			}
			switch field {
			case "caller":
				client.ID = "other-caller"
			case "caller-version":
				client.Version++
			case "tenant":
				s.config.APIKeyExchange.TenantID = "other-tenant"
			case "configuration", "configuration-revision", "absent-expiry":
				spec := s.config.APIKeyExchange.Configuration.Spec()
				switch field {
				case "configuration":
					spec.ID = "other-configuration"
				case "configuration-revision":
					spec.Revision++
				case "absent-expiry":
					spec.AllowLegacyNoExpiry = false
				}
				var err error
				s.config.APIKeyExchange.Configuration, err = apikey.NewConfiguration(spec)
				if err != nil {
					t.Fatal(err)
				}
			case "policy-namespace":
				s.config.APIKeyExchange.ClientPolicyNamespace = "other-namespace"
			case "source":
				request.SubjectToken = "\x00\xfe" + request.SubjectToken[2:]
			case "source-type":
				request.SubjectTokenType = oauth.AccessTokenType
			case "resource":
				request.Resource = "https://other.example"
			case "audience":
				request.Resource, request.Audience = "", request.Resource
			case "requested-token-type":
				request.RequestedTokenType = oauth.AccessTokenType
			case "scope":
				request.Scopes = []string{"identity:write"}
			case "network":
				request.Network = "192.0.2.2"
			}
			if s.legacyAPIKeyExchangeRequestCommitment(client, request) == original {
				t.Fatal("changed legacy source/caller/tenant/intent reused the original request commitment")
			}
		})
	}
}

func TestLegacyUSERKeyedEntryRejectsCallerCommandsAndUnselectedSources(t *testing.T) {
	s, selected, _, _ := legacyKeyedUnitFixture(t)
	key, err := identity.NewIdempotencyKey([]byte("legacy-user-operation"))
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := selected.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), oauth.TokenCommand{}, identity.IdempotencyKey{}); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("empty operation key accepted", err)
	}
	if _, err := selected.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), oauth.TokenCommand{Request: oauth.TokenRequest{CommandID: command}}, key); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("caller command reached legacy token execution", err)
	}
	s.config.Protocol.APIKeyExchange.LegacySHA256 = false
	if _, err := selected.ExchangeLegacyUserAPIKeyAccessKeyed(context.Background(), oauth.TokenCommand{}, key); !errors.Is(err, oauth.ErrUnsupportedGrant) {
		t.Fatal("unselected source reached legacy token execution", err)
	}
}

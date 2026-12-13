package oauthpostgres

import (
	"encoding/json"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// sessionAccessScopeDigest commits only the original native authorization
// inputs. The capability payload binds the subsequently allocated grant and
// issuing command separately; including them here would prevent keyed request
// preparation from identifying the same input before allocation.
func (s *Store) sessionAccessScopeDigest(g grantRecord, consentVersion uint64, claims []string) ([32]byte, error) {
	invalid := identity.InvalidInputError{Field: "session_access_scope"}
	if s == nil || s.identity == ([32]byte{}) || s.config.IntentKey == ([32]byte{}) ||
		s.config.Protocol.Issuer.String() == "" || !boundedText(s.config.Protocol.Environment, 128) || !boundedText(s.config.PolicyID, 128) ||
		!boundedText(string(g.Tenant), 128) || !boundedText(string(g.User), 128) || !boundedText(g.ClientID, 128) ||
		g.ClientVersion == 0 || g.ClientFingerprint == ([32]byte{}) || !boundedText(g.Resource, 2048) ||
		!boundedText(g.ConsentID, 128) || g.ConsentGeneration == 0 || consentVersion == 0 {
		return [32]byte{}, invalid
	}
	scopes, err := selectedScopes(g.Scopes)
	if err != nil {
		return [32]byte{}, invalid
	}
	selectedClaims, err := sessionAccessClaimSet(claims)
	if err != nil {
		return [32]byte{}, invalid
	}
	// The native session codec owns completeness and tagged-union shape. It
	// supplies no authentication or current authority; issuance still requires
	// the original session owner and coordinator checks.
	if _, err := sessionpg.OriginalSessionFromFields(g.Tenant, g.User, g.Source); err != nil {
		return [32]byte{}, invalid
	}
	original, err := identity.NewRequestIntent(g.Source)
	if err != nil {
		return [32]byte{}, invalid
	}
	source, ok := original.Fields()
	if !ok {
		return [32]byte{}, invalid
	}
	frame := struct {
		Schema                            uint32
		Configuration                     [32]byte
		Issuer, Environment, Policy       string
		Tenant                            identity.TenantID
		User                              identity.UserID
		ClientID                          string
		ClientVersion                     uint64
		ClientFingerprint                 [32]byte
		Resource, ConsentID               string
		ConsentGeneration, ConsentVersion uint64
		Scopes, Claims                    []string
		Source                            []identity.FeatureField
		Membership                        *sessionAccessMembershipSource `json:",omitempty"`
	}{
		Schema: 1, Configuration: s.identity,
		Issuer: s.config.Protocol.Issuer.String(), Environment: s.config.Protocol.Environment, Policy: s.config.PolicyID,
		Tenant: g.Tenant, User: g.User, ClientID: g.ClientID, ClientVersion: g.ClientVersion,
		ClientFingerprint: g.ClientFingerprint, Resource: g.Resource, ConsentID: g.ConsentID,
		ConsentGeneration: g.ConsentGeneration, ConsentVersion: consentVersion,
		Scopes: scopes, Claims: selectedClaims, Source: source,
		Membership: g.SessionMembership,
	}
	wire, err := json.Marshal(frame)
	if err != nil {
		return [32]byte{}, invalid
	}
	defer clear(wire)
	return s.intent("oauth-session-access-scope-v1", string(wire)), nil
}

func sessionAccessClaimSet(values []string) ([]string, error) {
	// Keep the selected private projection within RequestIntent's 128-field
	// budget; claim names are exact visible tokens, not normalizable input.
	if len(values) > 128 {
		return nil, identity.InvalidInputError{Field: "session_access_scope"}
	}
	for _, value := range values {
		if !boundedText(value, 128) || strings.ContainsAny(value, " \"\\") {
			return nil, identity.InvalidInputError{Field: "session_access_scope"}
		}
	}
	owned := make([]string, len(values))
	copy(owned, values)
	slices.Sort(owned)
	for i := 1; i < len(owned); i++ {
		if owned[i] == owned[i-1] {
			return nil, identity.InvalidInputError{Field: "session_access_scope"}
		}
	}
	return owned, nil
}

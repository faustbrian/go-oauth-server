package oauthpostgres

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

// Match the existing compact signing owner's payload ceiling before decoding
// or allocating from wire input. This codec is not an alternate JOSE parser.
const sessionAccessClaimsWireLimit = 8192

// sessionAccessClaims is only the private native password-browser projection.
// Root and Parent name the same original session: this profile does not chain
// exchanged tokens. Subject is the issuer-owned opaque subject, not a user ID.
// No lookup commitment, authentication proof, CSRF, custom claim, factor/passkey
// or workload authority enters the access token. Organization/member epochs are
// present only for the explicit native membership profile; ordinary issuance
// retains the original no-organization shape.
// These scalar snapshots establish no current authorization. The consuming
// owner must check exact configured issuer/environment/client/audience, consent,
// durable issuance and current authorities, and cap expiry by configuration and
// the source session before signing or accepting access. kid is header-only.
type sessionAccessClaims struct {
	Issuer                 string                         `json:"iss"`
	Environment            string                         `json:"environment"`
	Audience               string                         `json:"aud"`
	Subject                string                         `json:"sub"`
	TenantID               identity.TenantID              `json:"tenant_id"`
	OwnerKind              authorization.SubjectKind      `json:"owner_kind"`
	OwnerID                identity.UserID                `json:"owner_id"`
	ActorKind              authorization.SubjectKind      `json:"actor_kind"`
	ActorID                identity.ActorID               `json:"actor_id"`
	ClientID               string                         `json:"client_id"`
	ClientVersion          uint64                         `json:"client_version"`
	GrantID                string                         `json:"jti"`
	GrantVersion           uint64                         `json:"grant_version"`
	ConsentID              string                         `json:"consent_id"`
	ConsentVersion         uint64                         `json:"consent_version"`
	ConsentGeneration      uint64                         `json:"consent_generation"`
	Root                   sessionAccessClaimSource       `json:"root"`
	Parent                 sessionAccessClaimSource       `json:"parent"`
	Authority              sessionAccessClaimAuthority    `json:"authority"`
	SigningCompromiseEpoch uint64                         `json:"signing_compromise_epoch"`
	Purpose                string                         `json:"purpose"`
	IssuedAt               int64                          `json:"iat"`
	ExpiresAt              int64                          `json:"exp"`
	Scopes                 []string                       `json:"scopes"`
	Membership             *sessionAccessMembershipSource `json:"membership,omitempty"`
}

// Record versions and authority versions are independent dimensions. Session
// activity can advance a record without changing its lifecycle authority.
type sessionAccessClaimSource struct {
	SessionID      string `json:"session_id"`
	SessionVersion uint64 `json:"session_version"`
	FamilyID       string `json:"family_id"`
	FamilyVersion  uint64 `json:"family_version"`
}

type sessionAccessClaimAuthority struct {
	Global        uint64 `json:"global"`
	Tenant        uint64 `json:"tenant"`
	User          uint64 `json:"user"`
	Identifier    uint64 `json:"identifier"`
	Credential    uint64 `json:"credential"`
	Authorization uint64 `json:"authorization"`
	Session       uint64 `json:"session"`
	Family        uint64 `json:"family"`
}

func (sessionAccessClaims) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthpostgres.sessionAccessClaims(redacted)"))
}

func encodeSessionAccessClaims(c sessionAccessClaims) ([]byte, error) {
	if !validSessionAccessClaims(c) {
		return nil, oauth.ErrInvalidRequest
	}
	scopes, err := selectedScopes(c.Scopes)
	if err != nil {
		return nil, oauth.ErrInvalidRequest
	}
	c.Scopes = scopes
	wire, err := json.Marshal(c)
	if err != nil || len(wire) > sessionAccessClaimsWireLimit {
		return nil, oauth.ErrInvalidRequest
	}
	return wire, nil
}

func decodeSessionAccessClaims(wire []byte) (sessionAccessClaims, error) {
	if len(wire) == 0 || len(wire) > sessionAccessClaimsWireLimit {
		return sessionAccessClaims{}, oauth.ErrInvalidRequest
	}
	var c sessionAccessClaims
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c); err != nil {
		return sessionAccessClaims{}, oauth.ErrInvalidRequest
	}
	if err := decoder.Decode(new(struct{})); err != io.EOF {
		return sessionAccessClaims{}, oauth.ErrInvalidRequest
	}
	canonical, err := encodeSessionAccessClaims(c)
	// Both ends are issuer-owned. Exact re-encoding rejects duplicate keys,
	// alternate key spellings/order, whitespace and noncanonical scope order;
	// json.Decoder alone accepts several of those forms by design.
	if err != nil || !bytes.Equal(canonical, wire) {
		return sessionAccessClaims{}, oauth.ErrInvalidRequest
	}
	return c, nil
}

func validSessionAccessClaims(c sessionAccessClaims) bool {
	if !boundedText(c.Issuer, 2048) || !boundedText(c.Environment, 128) ||
		!boundedText(c.Audience, 2048) || !boundedText(c.Subject, 128) ||
		!boundedText(string(c.TenantID), 128) || !boundedText(string(c.OwnerID), 128) ||
		!boundedText(c.ClientID, 128) || !boundedText(c.GrantID, 128) || !boundedText(c.ConsentID, 128) {
		return false
	}
	if _, err := oauth.NewIssuer(c.Issuer); err != nil {
		return false
	}
	if c.OwnerKind != authorization.SubjectUser || c.ActorKind != authorization.SubjectUser ||
		c.ActorID != identity.ActorID(c.OwnerID) {
		return false
	}
	if c.Membership != nil && (!c.Membership.valid() || c.Membership.TenantID != c.TenantID || c.Membership.UserID != c.OwnerID) {
		return false
	}
	if c.ClientVersion == 0 || c.GrantVersion == 0 || c.ConsentVersion == 0 || c.ConsentGeneration == 0 ||
		c.Root != c.Parent || !boundedText(c.Root.SessionID, 128) || !boundedText(c.Root.FamilyID, 128) ||
		c.Root.SessionVersion == 0 || c.Root.FamilyVersion == 0 {
		return false
	}
	a := c.Authority
	if a.Global == 0 || a.Tenant == 0 || a.User == 0 || a.Identifier == 0 ||
		a.Credential == 0 || a.Authorization == 0 || a.Session == 0 || a.Family == 0 {
		return false
	}
	// Active issuance currently has only epoch 1. The signing owner rejects a
	// compromised kid independently; a caller cannot invent another epoch.
	if c.SigningCompromiseEpoch != 1 || c.Purpose != "session_access" {
		return false
	}
	// Positive integral Unix seconds avoid rounding or unsigned subtraction.
	// The shared-issuer profile bounds every child access token to five minutes.
	return c.IssuedAt > 0 && c.ExpiresAt > c.IssuedAt && c.ExpiresAt-c.IssuedAt <= 300
}

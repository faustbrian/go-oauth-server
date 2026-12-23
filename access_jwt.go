package oauthserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// AccessFormat selects how issued access tokens are represented. It is a
// closed, required choice: zero is rejected so no deployment receives a format
// it did not select. Both formats keep the same durable grant, so revocation,
// refresh-family replay and consent withdrawal behave identically.
type AccessFormat uint8

const (
	// AccessFormatOpaque issues the canonical 32-byte opaque bearer.
	AccessFormatOpaque AccessFormat = iota + 1
	// AccessFormatJWT issues an RFC 9068 ES256 JWT (typ "at+jwt") whose jti is
	// the durable opaque token identity. The v1 reference default.
	AccessFormatJWT
)

func (f AccessFormat) valid() bool { return f == AccessFormatOpaque || f == AccessFormatJWT }

const accessTokenPurpose compactPurpose = "at+jwt"

// clientSubjectPrefix namespaces client subjects. Every other subject must be
// an identifier, which cannot contain ':', so the namespaces cannot collide.
const clientSubjectPrefix = "client:"

// ClientSubject is the RFC 9068 sub for an access token with no user, such as
// client_credentials: the client ID in its own namespace, so it can never
// equal a user subject.
func ClientSubject(clientID string) string { return clientSubjectPrefix + clientID }

// validAccessSubject admits the namespaced subject of exactly the token's own
// client, or an identifier (letters, digits, '-', '_', '.'). A user or
// pairwise subject outside that alphabet is refused rather than escaped.
func validAccessSubject(subject, clientID string) bool {
	if strings.HasPrefix(subject, clientSubjectPrefix) {
		return subject == ClientSubject(clientID)
	}
	return identifier(subject)
}

// AccessJWTClaims is the closed RFC 9068 claim set an issuer signs. Subject is
// required (RFC 9068 section 2.2): the user's subject for the client (the
// pairwise subject for a pairwise client, never the raw user ID), or
// ClientSubject(ClientID) for grants with no user. Any other "client:" value
// is refused, and every other subject must be an identifier. Audience is the
// exact non-empty audience set.
// JTI is the canonical opaque token identity the durable grant is keyed by.
// IssuedAt and ExpiresAt are whole seconds.
type AccessJWTClaims struct {
	Issuer    Issuer
	Subject   string
	Audience  []string
	ClientID  string
	Scopes    []string
	IssuedAt  time.Time
	ExpiresAt time.Time
	JTI       string
}

type accessJWTWire struct {
	Iss      string   `json:"iss"`
	Sub      string   `json:"sub"`
	Aud      []string `json:"aud"`
	ClientID string   `json:"client_id"`
	Scope    string   `json:"scope,omitempty"`
	Iat      int64    `json:"iat"`
	Exp      int64    `json:"exp"`
	JTI      string   `json:"jti"`
}

func (c AccessJWTClaims) wire() (accessJWTWire, bool) {
	if !validOrigin(c.Issuer.String()) || !validAccessSubject(c.Subject, c.ClientID) || len(c.Audience) == 0 || len(c.Audience) > 8 ||
		!identifier(c.ClientID) || !opaque32(c.JTI) || c.IssuedAt.IsZero() || c.ExpiresAt.IsZero() ||
		c.IssuedAt.Nanosecond() != 0 || c.ExpiresAt.Nanosecond() != 0 || !c.IssuedAt.Before(c.ExpiresAt) || len(c.Scopes) > 64 {
		return accessJWTWire{}, false
	}
	for i, audience := range c.Audience {
		if !validOrigin(audience) || slices.Contains(c.Audience[:i], audience) {
			return accessJWTWire{}, false
		}
	}
	scope := strings.Join(c.Scopes, " ")
	if len(c.Scopes) != 0 {
		parsed, err := parseScopes(scope)
		if err != nil || !slices.Equal(parsed, c.Scopes) {
			return accessJWTWire{}, false
		}
	}
	return accessJWTWire{Iss: c.Issuer.String(), Sub: c.Subject, Aud: slices.Clone(c.Audience), ClientID: c.ClientID, Scope: scope,
		Iat: c.IssuedAt.Unix(), Exp: c.ExpiresAt.Unix(), JTI: c.JTI}, true
}

// SignAccessJWT signs a closed access-token claim set with typ "at+jwt" and
// reserves the active key until ExpiresAt, so the key stays published while
// the token can be presented. Signing is not issuance: only the native token
// Work that committed the grant may deliver the returned custody.
func (s *SigningService) SignAccessJWT(ctx context.Context, claims AccessJWTClaims) (Token, string, error) {
	encoded, ok := claims.wire()
	if !ok {
		return Token{}, "", ErrInvalidRequest
	}
	payload, err := json.Marshal(encoded)
	if err != nil {
		return Token{}, "", ErrUnavailable
	}
	wire, kid, err := s.signReservedCompact(ctx, payload, claims.ExpiresAt, accessTokenPurpose)
	if err != nil {
		return Token{}, "", err
	}
	return Token{state: &tokenState{wire: wire}}, kid, nil
}

// VerifiedAccessJWT is proof of an exact at+jwt signature and its decoded
// claims only. It is not current authority: consumers must still read the
// durable grant by JTI, which is where revocation and withdrawal live.
type VerifiedAccessJWT struct {
	claims      AccessJWTClaims
	kid         string
	readStarted time.Time
}

// Claims returns a copy of the verified claim set.
func (v VerifiedAccessJWT) Claims() AccessJWTClaims {
	c := v.claims
	c.Audience, c.Scopes = slices.Clone(c.Audience), slices.Clone(c.Scopes)
	return c
}

// KeyID returns the verified header key identifier.
func (v VerifiedAccessJWT) KeyID() string { return v.kid }

// ReadStartedAt is the signing-key read start; it renews no authority.
func (v VerifiedAccessJWT) ReadStartedAt() time.Time { return v.readStarted }
func (VerifiedAccessJWT) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserver.VerifiedAccessJWT(redacted)"))
}
func (VerifiedAccessJWT) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (VerifiedAccessJWT) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// VerifyAccessJWT validates the at+jwt envelope, signature and current
// signing-key eligibility, then strictly decodes the closed claim set. ID
// tokens and session-access JWTs are rejected. It checks neither iss, aud nor
// exp against any expected value, nor durable state: the consuming lookup must
// compare iss and aud with its own issuer and resource, exp with its clock,
// and then read the durable grant by jti.
func (s *SigningService) VerifyAccessJWT(ctx context.Context, wire string) (VerifiedAccessJWT, error) {
	proof, err := s.verifyCompact(ctx, wire, accessTokenPurpose)
	if err != nil {
		return VerifiedAccessJWT{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(proof.payload))
	decoder.DisallowUnknownFields()
	var w accessJWTWire
	if decoder.Decode(&w) != nil || decoder.More() {
		return VerifiedAccessJWT{}, ErrInvalidRequest
	}
	issuer, err := NewIssuer(w.Iss)
	if err != nil {
		return VerifiedAccessJWT{}, ErrInvalidRequest
	}
	scopes, err := parseScopes(w.Scope)
	if w.Scope == "" {
		scopes, err = nil, nil
	}
	if err != nil {
		return VerifiedAccessJWT{}, ErrInvalidRequest
	}
	claims := AccessJWTClaims{Issuer: issuer, Subject: w.Sub, Audience: w.Aud, ClientID: w.ClientID, Scopes: scopes,
		IssuedAt: time.Unix(w.Iat, 0).UTC(), ExpiresAt: time.Unix(w.Exp, 0).UTC(), JTI: w.JTI}
	if _, ok := claims.wire(); !ok {
		return VerifiedAccessJWT{}, ErrInvalidRequest
	}
	return VerifiedAccessJWT{claims: claims, kid: proof.kid, readStarted: proof.readStarted}, nil
}

// ParseAccessJWT copies an already issued access JWT into delivery custody. It
// checks compact JWS syntax only and establishes no validity or authority:
// native issuance uses it to deliver the token it signed and committed.
func ParseAccessJWT(wire string) (Token, error) {
	if len(wire) == 0 || len(wire) > maximumCompactJWTBytes || strings.Count(wire, ".") != 2 {
		return Token{}, ErrInvalidRequest
	}
	for _, b := range []byte(wire) {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.') {
			return Token{}, ErrInvalidRequest
		}
	}
	return Token{state: &tokenState{wire: strings.Clone(wire)}}, nil
}

func compactAccessSyntax(wire string) bool {
	_, err := ParseAccessJWT(wire)
	return err == nil
}

// accessBearer admits a presented access-token wire by syntax: always the
// opaque form (a refresh token, or opaque access), and a compact JWT only in
// the JWT profile. The durable lookup still decides; a jti is opaque-shaped
// but digests in a domain no opaque access lookup reads.
func (c Config) accessBearer(wire string) bool {
	return opaque32(wire) || c.AccessFormat == AccessFormatJWT && compactAccessSyntax(wire)
}

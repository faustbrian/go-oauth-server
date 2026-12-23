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

// AccessJWTClaims is the closed RFC 9068 claim set an issuer signs. Subject is
// empty for workload access. Audience is the exact non-empty audience set.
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
	Sub      string   `json:"sub,omitempty"`
	Aud      []string `json:"aud"`
	ClientID string   `json:"client_id"`
	Scope    string   `json:"scope,omitempty"`
	Iat      int64    `json:"iat"`
	Exp      int64    `json:"exp"`
	JTI      string   `json:"jti"`
}

func (c AccessJWTClaims) wire() (accessJWTWire, bool) {
	if !validOrigin(c.Issuer.String()) || c.Subject != "" && !visible(c.Subject, 128) || len(c.Audience) == 0 || len(c.Audience) > 8 ||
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
// tokens and session-access JWTs are rejected. It does not check expiry or
// durable state; the consuming lookup does both against its own clock.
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

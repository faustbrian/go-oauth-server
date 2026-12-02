package oauthserver

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"
)

type compactPurpose string

const (
	idTokenPurpose         compactPurpose = "JWT"
	sessionAccessPurpose   compactPurpose = "golib-session-access+jwt"
	maximumCompactJWTBytes                = 16384
)

// SessionAccessJWT is reveal-once custody of a signed JWT for the private
// authenticated-session profile. It is not an ID token, a committed grant,
// or current authorization. Copied values share the same reveal permission.
type SessionAccessJWT struct{ custody *tokenState }

// Digest hashes the exact signed compact bytes without revealing the JWT or
// spending the shared reveal permission. Zero custody returns ErrInvalidRequest.
// This commitment is not authentication, current authority, or a keyed durable
// lookup. Bind it under a separate key and domain before persistence.
func (t SessionAccessJWT) Digest() ([32]byte, error) {
	if t.custody == nil {
		return [32]byte{}, ErrInvalidRequest
	}
	return sha256.Sum256([]byte(t.custody.wire)), nil
}

// Reveal releases the wire representation once. The caller must not deliver
// it until the corresponding grant and session fences have committed.
func (t SessionAccessJWT) Reveal() (string, error) { return (Token{state: t.custody}).Reveal() }
func (SessionAccessJWT) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserver.SessionAccessJWT(redacted)"))
}
func (SessionAccessJWT) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (SessionAccessJWT) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// SignSessionAccessJWT signs a closed issuer-owned claims object with the fixed
// private session-access JOSE type and existing durable key reservation. As
// with SignCompact, this capability does not validate claims or issue a grant.
// The private operation must bound expiry by its source session, supply its own
// claims (never caller JSON), and commit before letting the JWT leave custody.
func (s *SigningService) SignSessionAccessJWT(ctx context.Context, claims []byte, expires time.Time) (SessionAccessJWT, string, error) {
	wire, kid, err := s.signReservedCompact(ctx, claims, expires, sessionAccessPurpose)
	if err != nil {
		return SessionAccessJWT{}, "", err
	}
	return SessionAccessJWT{custody: &tokenState{wire: wire}}, kid, nil
}

// VerifiedSessionAccessJWT is proof of the exact signed private JOSE envelope
// only. The consuming owner still checks expiry, issuer, audience, durable
// issuance, and current session and authorization before accepting access.
type VerifiedSessionAccessJWT struct{ proof VerifiedCompact }

// KeyID returns the verified header key identifier.
func (v VerifiedSessionAccessJWT) KeyID() string { return v.proof.KeyID() }

// Payload returns a copy of the exact authenticated claims bytes.
func (v VerifiedSessionAccessJWT) Payload() []byte { return v.proof.Payload() }

// Digest binds the original wire representation for exact issuance checks.
func (v VerifiedSessionAccessJWT) Digest() [32]byte { return v.proof.Digest() }

// ReadStartedAt preserves the original signing-key authority read time; use of
// this proof must not renew the freshness of that authority.
func (v VerifiedSessionAccessJWT) ReadStartedAt() time.Time { return v.proof.ReadStartedAt() }
func (VerifiedSessionAccessJWT) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserver.VerifiedSessionAccessJWT(redacted)"))
}
func (VerifiedSessionAccessJWT) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }
func (VerifiedSessionAccessJWT) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// VerifySessionAccessJWT validates the fixed private signature envelope and
// current signing key using the existing bounded read-only verification owner.
// It rejects ID tokens and does not establish claim or grant authority.
func (s *SigningService) VerifySessionAccessJWT(ctx context.Context, wire string) (VerifiedSessionAccessJWT, error) {
	proof, err := s.verifyCompact(ctx, wire, sessionAccessPurpose)
	if err != nil {
		return VerifiedSessionAccessJWT{}, err
	}
	return VerifiedSessionAccessJWT{proof: proof}, nil
}

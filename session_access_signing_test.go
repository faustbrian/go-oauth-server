package oauthserver_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

type sessionAccessSigningLifecycle struct {
	retainedVerificationKey
	reservedUntil time.Time
	reserveErr    error
}

func (l *sessionAccessSigningLifecycle) ReserveSigningKey(_ context.Context, kid string, expiry time.Time) error {
	if l.reserveErr != nil {
		return l.reserveErr
	}
	if kid != l.key.Kid {
		return oauth.ErrAccessDenied
	}
	l.reservedUntil = expiry
	return nil
}

func TestSessionAccessJWTSigningSeparatesIDTokenPurpose(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 2, 9, 20, 0, 0, time.UTC)
	authority, err := oauth.NewSigningAuthority(clockFunc(func() time.Time { return now }), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.AddKey("session-purpose", private); err != nil {
		t.Fatal(err)
	}
	keys, err := authority.PublicKeys(ctx)
	if err != nil || len(keys) != 1 {
		t.Fatal("publish signer key", err)
	}
	if err := authority.Activate(keys[0].Kid); err != nil {
		t.Fatal(err)
	}
	lifecycle := &sessionAccessSigningLifecycle{retainedVerificationKey: retainedVerificationKey{key: keys[0]}}
	signer, err := oauth.NewSigningService(authority, lifecycle)
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte(`{"iss":"https://issuer.example","aud":"https://resource.example"}`)
	expiry := now.Add(17 * time.Second)
	var unconfigured oauth.SigningService
	if token, _, err := unconfigured.SignSessionAccessJWT(ctx, payload, expiry); !errors.Is(err, oauth.ErrInvalidRequest) || token != (oauth.SessionAccessJWT{}) {
		t.Fatal("an unconfigured signer must fail closed", err)
	}
	privateAccess, kid, err := signer.SignSessionAccessJWT(ctx, payload, expiry)
	if err != nil || kid != keys[0].Kid || lifecycle.reservedUntil != expiry {
		t.Fatal("private signing must reserve expiry under the exact active key", err)
	}
	copyAccess := privateAccess
	beforeReveal, err := privateAccess.Digest()
	if err != nil {
		t.Fatal("digest denied signed custody before delivery", err)
	}
	copyDigest, err := copyAccess.Digest()
	if err != nil || copyDigest != beforeReveal {
		t.Fatal("copied custody changed the exact signed digest", err)
	}
	privateWire, err := privateAccess.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if beforeReveal != sha256.Sum256([]byte(privateWire)) {
		t.Fatal("custody digest did not hash the exact signed compact bytes")
	}
	afterReveal, err := copyAccess.Digest()
	if err != nil || afterReveal != beforeReveal {
		t.Fatal("revealing custody changed or invalidated its immutable digest", err)
	}
	assertPrivateAccessJWSEnvelope(t, privateWire, kid, &private.PublicKey)
	if next, err := copyAccess.Reveal(); !errors.Is(err, oauth.ErrAlreadyRevealed) || next != "" {
		t.Fatal("secret custody released the same token again")
	}
	if strings.Contains(fmt.Sprintf("%+v", privateAccess), privateWire) {
		t.Fatal("diagnostics exposed private token")
	}
	if _, err := json.Marshal(privateAccess); err == nil {
		t.Fatal("implicit serialization exposed private token custody")
	}
	proof, err := signer.VerifySessionAccessJWT(ctx, privateWire)
	if err != nil || proof.KeyID() != kid || string(proof.Payload()) != string(payload) || proof.ReadStartedAt() != now {
		t.Fatal("private verifier did not return signature and original key read", err)
	}
	if proof.Digest() != beforeReveal {
		t.Fatal("signed custody and verified envelope disagree on the exact wire digest")
	}
	before := lifecycle.reads
	if _, err := signer.VerifyCompact(ctx, privateWire); !errors.Is(err, oauth.ErrInvalidRequest) || lifecycle.reads != before {
		t.Fatal("ID-token verifier accepted a private access token")
	}

	identityToken, _, err := signer.SignCompact(ctx, payload, expiry)
	if err != nil {
		t.Fatal(err)
	}
	identityWire, err := identityToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.VerifyCompact(ctx, identityWire); err != nil {
		t.Fatal("unmodified ID-token envelope no longer verifies", err)
	}
	before = lifecycle.reads
	if _, err := signer.VerifySessionAccessJWT(ctx, identityWire); !errors.Is(err, oauth.ErrInvalidRequest) || lifecycle.reads != before {
		t.Fatal("private verifier accepted an ID token")
	}

	lifecycle.denied = true
	if _, err := signer.VerifySessionAccessJWT(ctx, privateWire); !errors.Is(err, oauth.ErrAccessDenied) {
		t.Fatal("private verifier ignored current key authority", err)
	}
	lifecycle.reserveErr = oauth.ErrUnavailable
	refused, refusedKey, err := signer.SignSessionAccessJWT(ctx, payload, expiry)
	if wire, _ := refused.Reveal(); !errors.Is(err, oauth.ErrUnavailable) || refusedKey != "" || wire != "" {
		t.Fatal("failed durable reservation yielded a private token", err)
	}
}

func TestSessionAccessJWTZeroDigestDenies(t *testing.T) {
	var token oauth.SessionAccessJWT
	digest, err := token.Digest()
	if !errors.Is(err, oauth.ErrInvalidRequest) || digest != ([32]byte{}) {
		t.Fatal("zero custody returned a digest or a non-redacted denial")
	}
	if wire, err := token.Reveal(); !errors.Is(err, oauth.ErrInvalidRequest) || wire != "" {
		t.Fatal("digest changed zero custody into revealable material")
	}
}

func assertPrivateAccessJWSEnvelope(t *testing.T, wire, kid string, key *ecdsa.PublicKey) {
	t.Helper()
	parts := strings.Split(wire, ".")
	if len(parts) != 3 {
		t.Fatal("expected compact JWS")
	}
	header, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		t.Fatal("invalid header encoding")
	}
	var fields struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(header, &fields); err != nil || fields.Alg != "ES256" || fields.Typ != "golib-session-access+jwt" || fields.Kid != kid {
		t.Fatal("private JWT did not use the fixed private access JOSE profile")
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(signature) != 64 {
		t.Fatal("expected fixed-width ES256 signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("independent ES256 verifier rejected the private JWT envelope")
	}
}

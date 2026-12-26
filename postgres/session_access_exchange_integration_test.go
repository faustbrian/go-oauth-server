//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func TestNativeSessionAccessExchangeCommitsJWTOnceAndReplaysOnlyMetadata(t *testing.T) {
	const lifetime = 30 * time.Second
	fault := &oauthCommitFault{}
	f := passwordFixture(t, fault)
	issuerClock := &sessionAccessFixtureClock{}
	f.oauth.Protocol.Clock = issuerClock
	f.oauth.ConsentManagement = true
	configurePrivateProofFixturePolicy(t, &f)
	base := oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}
	consent := oauthpostgres.ConsentMigrationSource{Base: base, Schema: "oauth_store", Version: 7002}
	signing := oauthpostgres.SigningMigrationSource{Base: consent, Schema: "oauth_store", Version: 7003}
	private := oauthpostgres.SessionAccessMigrationSource{Base: signing, Schema: "oauth_store", Version: 7004}
	core, _, _, store, key := oidcFixtureWithLifecycle(t, &f, clock.System{}, nil, private)
	proofs, issuer, prepare := privateProofServiceFixture(t, f, store)
	consentedCode(t, f, core)
	prepared, err := proofs.Prepare(f.ctx, prepare)
	if err != nil || prepared.Completion.Outcome != identity.CommitOutcomeCommitted || prepared.Completion.Replayed || prepared.GrantID == "" {
		t.Fatal("current password session and exact managed consent did not commit a proof", err)
	}
	grant, origin, _, err := issuer.ValidateIssuedProof(f.ctx, f.pool, prepared.Proof, "identity.oauth-server.session-token")
	if err != nil || origin != prepared.Completion.CommandID || grant.Payload().Resource != prepared.GrantID || grant.Payload().MaxUses != 1 {
		t.Fatal("exchange fixture lacks genuine committed one-use proof provenance", err)
	}
	firstProof, retryProof := duplicateSessionAccessProofForRetry(t, f.ctx, prepared.Proof)

	authority, err := oauth.NewSigningAuthority(f.oauth.Protocol.Clock, f.oauth.Protocol.AccessTTL)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := oauth.NewSigningService(authority, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.Install(f.ctx, "initial", key); err != nil {
		t.Fatal("restore the existing private key without replacing its publication", err)
	}
	if err := restored.Activate(f.ctx, "initial"); err != nil {
		t.Fatal("reuse the already published active signing key", err)
	}
	var subjectKey, digestKey [32]byte
	if _, err := rand.Read(subjectKey[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(digestKey[:]); err != nil {
		t.Fatal(err)
	}
	owner, err := oauthpostgres.NewSessionAccessService(proofs, oauthpostgres.SessionAccessConfig{
		Signing: authority, Lifetime: lifetime, SubjectKey: subjectKey,
		CurrentDigestVersion: 1, DigestKeys: map[uint32][32]byte{1: digestKey},
	})
	if err != nil {
		t.Fatal("compose native private JWT exchange", err)
	}
	browserToken, err := session.ParseToken(f.browser.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, browserToken)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := f.sessions.Get(f.ctx, session.GetRequest{TenantID: f.tenant, Credential: credential})
	if err != nil || !observed.Authenticated {
		t.Fatal("read genuine source browser lifetime", err)
	}
	source, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	sourceLifetime, err := observed.Session.Lifetime(f.oauth.Protocol.Clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	before := readSessionAccessExchangeState(t, f, prepared.GrantID, prepared.Completion.CommandID)
	if before.issuances != 0 || before.privateGrants != 0 || before.proofs != 1 || before.proofUses != 0 || before.exchangeAudits != 0 {
		t.Fatal("proof preparation must not create JWT grant authority or spend its proof")
	}
	request := oauthpostgres.SessionTokenRequest{
		SessionAccessProofRequest: prepare, Proof: firstProof,
		ProofCommandID: prepared.Completion.CommandID, GrantID: prepared.GrantID,
	}
	request.RequestKey = privateProofRequestKey(t, "private-session-token-first")
	started := f.oauth.Protocol.Clock.Now()
	issued, err := owner.SessionToken(f.ctx, request)
	completed := f.oauth.Protocol.Clock.Now()
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Completion.Replayed || issued.Completion.CommandID == "" {
		t.Fatal("genuine native exchange did not acknowledge a first committed JWT", err)
	}
	if !slices.Equal(issued.Scopes, []string{"identity:read"}) || !issued.ExpiresAt.After(started) ||
		issued.ExpiresAt.After(completed.Add(lifetime)) || issued.ExpiresAt.After(sourceLifetime.ExpiresAt) {
		t.Fatal("delivered JWT exceeded configured scope or source/configured lifetime")
	}
	wire, err := issued.AccessToken.Reveal()
	if err != nil {
		t.Fatal("known committed JWT was not deliverable", err)
	}
	if again, err := issued.AccessToken.Reveal(); err == nil || again != "" {
		t.Fatal("committed JWT custody was revealed twice")
	}
	claims := readSessionAccessJWTClaims(t, wire, key)
	if claims.Issuer != f.oauth.Protocol.Issuer.String() || claims.Audience != f.oauth.Protocol.Resource ||
		claims.Environment != f.oauth.Protocol.Environment || claims.ClientID != "public-web" || claims.Purpose != "session_access" ||
		claims.GrantID != prepared.GrantID || claims.TenantID != string(f.tenant) || claims.OwnerID != "" ||
		claims.Subject == "" || claims.Subject == string(source.UserID) ||
		!slices.Equal(claims.Scopes, issued.Scopes) || claims.ExpiresAt != issued.ExpiresAt.Unix() ||
		claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > int64(lifetime/time.Second) ||
		claims.Root.SessionID != source.SessionID || claims.Root.FamilyID != source.FamilyID || claims.Root != claims.Parent {
		t.Fatal("private JWT claims did not preserve the configured profile and genuine source")
	}
	after := readSessionAccessExchangeState(t, f, prepared.GrantID, prepared.Completion.CommandID)
	if after.grants != before.grants+1 || after.privateGrants != 1 || after.issuances != 1 || after.artifacts != before.artifacts ||
		after.proofs != 1 || after.proofUses != 1 || after.exchangeAudits != 1 || after.activeKid != "initial" ||
		after.issuanceKid != "initial" || after.digestVersion != 1 || !after.grantExpiry.Equal(issued.ExpiresAt) {
		t.Fatal("JWT exchange did not atomically create one durable grant/sidecar, spend one proof and audit once without opaque artifacts")
	}

	request.Proof = retryProof
	replayed, err := owner.SessionToken(f.ctx, request)
	if err != nil || replayed.Completion.Outcome != identity.CommitOutcomeCommitted || !replayed.Completion.Replayed ||
		replayed.Completion.CommandID != issued.Completion.CommandID {
		t.Fatal("same proof bytes and request key did not recover the original completion", err)
	}
	assertNoSessionAccessDelivery(t, replayed)
	if replayState := readSessionAccessExchangeState(t, f, prepared.GrantID, prepared.Completion.CommandID); replayState != after {
		t.Fatal("metadata-only retry created a second grant, issuance, artifact, proof consumption or exchange audit")
	}

	t.Run("lost commit acknowledgment", func(t *testing.T) {
		prepare.RequestKey = privateProofRequestKey(t, "private-session-proof-for-lost-access-response")
		second, err := proofs.Prepare(f.ctx, prepare)
		if err != nil || second.Completion.Outcome != identity.CommitOutcomeCommitted || second.GrantID == prepared.GrantID {
			t.Fatal("separate authorized preparation did not produce its own proof", err)
		}
		firstProof, retryProof := duplicateSessionAccessProofForRetry(t, f.ctx, second.Proof)
		request.RequestKey = privateProofRequestKey(t, "private-session-token-lost-response")
		request.Proof, request.ProofCommandID, request.GrantID = firstProof, second.Completion.CommandID, second.GrantID
		fault.armed.Store(true)
		lost, err := owner.SessionToken(f.ctx, request)
		fault.armed.Store(false)
		var unknown identity.UnknownCommitError
		if !fault.hit.Load() || !errors.As(err, &unknown) || lost.Completion.Outcome != identity.CommitOutcomeUnknown ||
			lost.Completion.CommandID == "" || lost.Completion.CommandID != unknown.CommandID {
			t.Fatal("lost JWT commit did not retain the unknown origin", err)
		}
		assertNoSessionAccessDelivery(t, lost)
		committed := readSessionAccessExchangeState(t, f, second.GrantID, second.Completion.CommandID)
		if committed.privateGrants != 1 || committed.grants != after.grants+1 || committed.issuances != after.issuances+1 ||
			committed.proofs != 1 || committed.proofUses != 1 || committed.exchangeAudits != after.exchangeAudits+1 || committed.artifacts != after.artifacts {
			t.Fatal("unacknowledged commit did not retain one complete private issuance")
		}
		request.Proof = retryProof
		recovered, err := owner.SessionToken(f.ctx, request)
		if err != nil || recovered.Completion.Outcome != identity.CommitOutcomeCommitted || !recovered.Completion.Replayed ||
			recovered.Completion.CommandID != lost.Completion.CommandID {
			t.Fatal("retry did not reconcile the first known private issuance outcome", err)
		}
		assertNoSessionAccessDelivery(t, recovered)
		if state := readSessionAccessExchangeState(t, f, second.GrantID, second.Completion.CommandID); state != committed {
			t.Fatal("lost response recovery consumed or issued again")
		}
	})

	t.Run("resource verification retains the original cutoff", func(t *testing.T) {
		checkSessionAccessResourceRevocation(t, f, owner, issuerClock, wire, issued.ExpiresAt, source.UserID)
	})
}

type sessionAccessFixtureClock struct{ fixed atomic.Pointer[time.Time] }

func (c *sessionAccessFixtureClock) Now() time.Time {
	if now := c.fixed.Load(); now != nil {
		return *now
	}
	return time.Now().UTC()
}

func checkSessionAccessResourceRevocation(t *testing.T, f authenticatedPasswordFixture, owner *oauthpostgres.SessionAccessService,
	issuerClock *sessionAccessFixtureClock, wire string, expiry time.Time, user identity.UserID) {
	t.Helper()
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	policy := oauth.ResourceVerificationConfig{Issuer: f.oauth.Protocol.Issuer, Environment: f.oauth.Protocol.Environment,
		TenantID: f.tenant, ClientID: "public-web", ClientVersion: 1, Resource: f.oauth.Protocol.Resource,
		Scopes: scopes, MaximumDuration: 4 * time.Second}
	uncached, err := oauthpostgres.NewSessionAccessResourceVerifier(owner, policy)
	if err != nil {
		t.Fatal("compose direct private resource authority", err)
	}
	policy.Cache = oauth.ResourceCachePolicy{Capacity: 2, ClockUncertainty: time.Second, DecisionRaceBudget: time.Second}
	cached, err := oauthpostgres.NewSessionAccessResourceVerifier(owner, policy)
	if err != nil {
		t.Fatal("compose bounded private resource cache", err)
	}
	request := oauth.ResourceVerifyRequest{AccessToken: wire, Scope: "identity:read"}
	start := issuerClock.Now().Truncate(time.Microsecond)
	issuerClock.fixed.Store(&start)
	principal, err := cached.Verify(f.ctx, request)
	if err != nil || principal.TenantID() != f.tenant || string(principal.Subject()) != string(user) || principal.RequireScope(request.Scope) != nil ||
		principal.ValidUntil().After(start.Add(20*time.Second)) || !principal.ValidUntil().Before(expiry) {
		t.Fatal("unexpired JWT did not produce bounded current resource authority", err)
	}
	if _, err := uncached.Verify(f.ctx, oauth.ResourceVerifyRequest{AccessToken: "not-a-compact-jwt", Scope: request.Scope}); !errors.Is(err, oauth.ErrInvalidResourceToken) {
		t.Fatal("private verifier accepted an unrelated token format", err)
	}

	f.signOut()
	if fresh, err := uncached.Verify(f.ctx, request); !errors.Is(err, oauth.ErrInvalidResourceToken) || fresh.Subject() != "" {
		t.Fatal("primary resource check accepted a JWT from the revoked session", err)
	}
	warm, err := cached.Verify(f.ctx, request)
	if err != nil || warm.ValidUntil() != principal.ValidUntil() || warm.RequireScope(request.Scope) != nil {
		t.Fatal("warm evidence reread the revoked source or changed its original cutoff", err)
	}
	cutoff := principal.ValidUntil()
	issuerClock.fixed.Store(&cutoff)
	if !issuerClock.Now().Before(expiry) {
		t.Fatal("the test crossed JWT expiry as well as current-authority evidence expiry")
	}
	if warm.RequireScope(request.Scope) == nil {
		t.Fatal("copied private resource authority survived its original cutoff")
	}
	if expired, err := cached.Verify(f.ctx, request); !errors.Is(err, oauth.ErrInvalidResourceToken) || expired.Subject() != "" {
		t.Fatal("expired private evidence was reused or renewed after sign-out", err)
	}
}

func assertNoSessionAccessDelivery(t *testing.T, result oauthpostgres.SessionTokenResult) {
	t.Helper()
	if wire, err := result.AccessToken.Reveal(); err == nil || wire != "" || !result.ExpiresAt.IsZero() || len(result.Scopes) != 0 {
		t.Fatal("unacknowledged or historical result exposed or renewed JWT custody")
	}
}

// Reparse the same issued bytes only in this fixture to model a transport retry;
// production proof custody still moves once into each exchange attempt.
func duplicateSessionAccessProofForRetry(t *testing.T, ctx context.Context, proof capability.Proof) (first, retry capability.Proof) {
	t.Helper()
	err := proof.Transfer(ctx, func(_ context.Context, wire []byte) error {
		var err error
		first, err = capability.ParseProof(string(wire), capability.DefaultLimits())
		if err != nil {
			return err
		}
		retry, err = capability.ParseProof(string(wire), capability.DefaultLimits())
		return err
	})
	if err != nil {
		t.Fatal("retain the genuine proof for exactly one simulated request retry", err)
	}
	return first, retry
}

type sessionAccessExchangeState struct {
	grants, privateGrants, issuances, artifacts, proofs, proofUses, exchangeAudits int
	activeKid, issuanceKid                                                         string
	digestVersion                                                                  int64
	grantExpiry                                                                    time.Time
}

func readSessionAccessExchangeState(t *testing.T, f authenticatedPasswordFixture, grantID string, proofCommand identity.CommandID) sessionAccessExchangeState {
	t.Helper()
	var s sessionAccessExchangeState
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
	 (SELECT count(*) FROM oauth_store.grants),
	 (SELECT count(*) FROM oauth_store.grants WHERE grant_id=$1 AND state='active' AND version=1),
	 (SELECT count(*) FROM oauth_store.session_access_issuances),
	 (SELECT count(*) FROM oauth_store.artifacts),
	 (SELECT count(*) FROM capability_identity_one_use WHERE origin_command_id=$2 AND purpose='identity.oauth-server.session-token'),
	 (SELECT uses FROM capability_identity_one_use WHERE origin_command_id=$2 AND purpose='identity.oauth-server.session-token'),
	 (SELECT count(*) FROM audit.records WHERE action='identity.oauth_server.exchange_session' AND outcome=1),
	 (SELECT kid FROM oauth_store.signing_selection WHERE singleton),
	 COALESCE((SELECT kid FROM oauth_store.session_access_issuances WHERE grant_id=$1),''),
	 COALESCE((SELECT digest_version FROM oauth_store.session_access_issuances WHERE grant_id=$1),0),
	 COALESCE((SELECT expires_at FROM oauth_store.grants WHERE grant_id=$1),'epoch'::timestamptz)`,
		grantID, string(proofCommand)).Scan(&s.grants, &s.privateGrants, &s.issuances, &s.artifacts, &s.proofs, &s.proofUses,
		&s.exchangeAudits, &s.activeKid, &s.issuanceKid, &s.digestVersion, &s.grantExpiry)
	if err != nil {
		t.Fatal("read durable native JWT exchange state", err)
	}
	return s
}

type sessionAccessJWTFixtureClaims struct {
	Issuer      string `json:"iss"`
	Audience    string `json:"aud"`
	Environment string `json:"environment"`
	Subject     string `json:"sub"`
	TenantID    string `json:"tenant_id"`
	// OwnerID must stay absent: no claim names the internal user.
	OwnerID   string   `json:"owner_id"`
	ClientID  string   `json:"client_id"`
	GrantID   string   `json:"jti"`
	Purpose   string   `json:"purpose"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
	Scopes    []string `json:"scopes"`
	Root      struct {
		SessionID string `json:"session_id"`
		FamilyID  string `json:"family_id"`
	} `json:"root"`
	Parent struct {
		SessionID string `json:"session_id"`
		FamilyID  string `json:"family_id"`
	} `json:"parent"`
}

func readSessionAccessJWTClaims(t *testing.T, wire string, key *ecdsa.PrivateKey) sessionAccessJWTFixtureClaims {
	t.Helper()
	parts := strings.Split(wire, ".")
	if len(parts) != 3 {
		t.Fatal("native exchange did not return a compact signed JWT")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal("decode private JWT header", err)
	}
	var header struct{ Alg, Typ, Kid string }
	if json.Unmarshal(headerBytes, &header) != nil || header.Alg != "ES256" || header.Typ != "golib-session-access+jwt" || header.Kid != "initial" {
		t.Fatal("native JWT did not use the fixed private JOSE type and existing signing key")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != 64 {
		t.Fatal("native JWT lacks an ES256 signature", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("native JWT was not signed by the already published key")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal("decode private JWT claims", err)
	}
	var claims sessionAccessJWTFixtureClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal("parse native private JWT claims", err)
	}
	return claims
}

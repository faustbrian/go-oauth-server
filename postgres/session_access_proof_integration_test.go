//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

func TestNativeSessionAccessProofUsesCommittedConsentAndCurrentSession(t *testing.T) {
	fixture := passwordFixture(t)
	core, owner, issuer, request := sessionAccessProofFixture(t, &fixture)
	if result, err := owner.Prepare(fixture.ctx, request); !errors.Is(err, oauth.ErrAccessDenied) || result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("session alone must not issue an unconsented proof", err)
	}
	consentedCode(t, fixture, core)
	first, err := owner.Prepare(fixture.ctx, request)
	if err != nil || first.Completion.Outcome != identity.CommitOutcomeCommitted || first.Completion.Replayed || first.GrantID == "" {
		t.Fatal("genuine consent and current session did not issue proof", err)
	}
	grant, origin, _, err := issuer.ValidateIssuedProof(fixture.ctx, fixture.pool, first.Proof, "identity.oauth-server.session-token")
	if err != nil || origin != first.Completion.CommandID || grant.Payload().Resource != first.GrantID ||
		grant.Payload().MaxUses != 1 || grant.Payload().Bearer || !grant.Payload().ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatal("the delivered proof did not have original, unused PostgreSQL issuance", err)
	}
	assertPrivateProofRetry(t, &fixture, owner, request, origin)
	var issuedProofs, accessGrants int
	if err := fixture.pool.Raw().QueryRow(fixture.ctx, `SELECT
	(SELECT count(*) FROM capability_identity_one_use WHERE purpose='identity.oauth-server.session-token'),
	(SELECT count(*) FROM oauth_store.grants WHERE grant_id=$1)`, first.GrantID).Scan(&issuedProofs, &accessGrants); err != nil || issuedProofs != 1 || accessGrants != 0 {
		t.Fatal("preparation must be one issued proof without access authority", err)
	}
	fixture.signOut()
	request.RequestKey = privateProofRequestKey(t, "private-session-proof-revoked")
	if result, err := owner.Prepare(fixture.ctx, request); !errors.Is(err, oauth.ErrAccessDenied) || result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("revoked session issued a new proof", err)
	}
}

func TestNativeSessionAccessProofLostCommitNeverRedelivers(t *testing.T) {
	fault := &oauthCommitFault{capabilityIssuance: true}
	fixture := passwordFixture(t, fault)
	core, owner, _, request := sessionAccessProofFixture(t, &fixture)
	consentedCode(t, fixture, core)
	fault.armed.Store(true)
	lost, err := owner.Prepare(fixture.ctx, request)
	var unknown identity.UnknownCommitError
	if !fault.hit.Load() || !errors.As(err, &unknown) || lost.Completion.Outcome != identity.CommitOutcomeUnknown ||
		lost.Completion.CommandID == "" || lost.Completion.CommandID != unknown.CommandID {
		t.Fatal("lost proof issuance COMMIT did not retain the unknown origin", err)
	}
	assertNoPrivateProofDelivery(t, lost)
	assertPrivateProofRetry(t, &fixture, owner, request, lost.Completion.CommandID)
	var issued int
	if err := fixture.pool.Raw().QueryRow(fixture.ctx,
		`SELECT count(*) FROM capability_identity_one_use WHERE purpose='identity.oauth-server.session-token'`).Scan(&issued); err != nil || issued != 1 {
		t.Fatal("original proof issuance was lost or repeated", err)
	}
}

func TestNativeSessionAccessProofPreservesSelectedConsentDeadline(t *testing.T) {
	fixture := passwordFixture(t)
	configurePrivateProofFixturePolicy(t, &fixture)
	core, _, store := silentOIDCFixture(t, &fixture, 30*time.Second)
	owner, _, request := privateProofServiceFixture(t, fixture, store)
	consentedCode(t, fixture, core)
	var expiry time.Time
	if err := fixture.pool.Raw().QueryRow(fixture.ctx, `SELECT expires_at FROM oauth_store.consents`).Scan(&expiry); err != nil {
		t.Fatal("read the original approval deadline", err)
	}
	first, err := owner.Prepare(fixture.ctx, request)
	if err != nil || first.Completion.Outcome != identity.CommitOutcomeCommitted || first.Proof.ValidateBounds(1, 16<<10) != nil || !first.ExpiresAt.Equal(expiry.Truncate(time.Second)) {
		t.Fatalf("private proof must have the original exclusive approval cutoff (outcome=%v): %v", first.Completion.Outcome, err)
	}
	for _, tc := range []struct{ name, fixtureSQL string }{
		{"expired", `UPDATE oauth_store.consents SET granted_at=statement_timestamp()-interval '31 seconds', expires_at=statement_timestamp()-interval '1 second'`},
		{"legacy", `UPDATE oauth_store.consents SET expires_at=NULL`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := fixture.pool.Raw().Exec(fixture.ctx, tc.fixtureSQL); err != nil {
				t.Fatal("set approval fixture state", err)
			}
			request.RequestKey = privateProofRequestKey(t, "private-session-proof-"+tc.name)
			result, err := owner.Prepare(fixture.ctx, request)
			if !errors.Is(err, oauth.ErrAccessDenied) || result.Completion.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("noncurrent reusable approval authorized another proof", err)
			}
			assertNoPrivateProofDelivery(t, result)
		})
	}
}

func assertPrivateProofRetry(t *testing.T, fixture *authenticatedPasswordFixture, owner *oauthpostgres.SessionAccessProofService, request oauthpostgres.SessionAccessProofRequest, origin identity.CommandID) {
	t.Helper()
	replayed, err := owner.Prepare(fixture.ctx, request)
	if err != nil || replayed.Completion.Outcome != identity.CommitOutcomeCommitted ||
		!replayed.Completion.Replayed || replayed.Completion.CommandID != origin {
		t.Fatal("same request key must recover only the original proof completion", err)
	}
	assertNoPrivateProofDelivery(t, replayed)
}

func assertNoPrivateProofDelivery(t *testing.T, result oauthpostgres.SessionAccessProofResult) {
	t.Helper()
	if result.Proof.ValidateBounds(1, 16<<10) == nil || result.GrantID != "" || !result.ExpiresAt.IsZero() {
		t.Fatal("non-delivery result exposed proof or grant custody")
	}
}

func sessionAccessProofFixture(t *testing.T, fixture *authenticatedPasswordFixture) (*oauth.Service, *oauthpostgres.SessionAccessProofService, *capabilitypg.Issuer, oauthpostgres.SessionAccessProofRequest) {
	t.Helper()
	fixture.oauth.ConsentManagement = true
	configurePrivateProofFixturePolicy(t, fixture)
	core, _, _, store, _ := oidcFixture(t, fixture)
	owner, issuer, request := privateProofServiceFixture(t, *fixture, store)
	return core, owner, issuer, request
}

func privateProofServiceFixture(t *testing.T, fixture authenticatedPasswordFixture, store *oauthpostgres.Store) (*oauthpostgres.SessionAccessProofService, *capabilitypg.Issuer, oauthpostgres.SessionAccessProofRequest) {
	t.Helper()
	issuer, codec, audience := nativeSessionAccessCapabilityIssuer(t, fixture.oauth.Protocol.Issuer)
	owner, err := oauthpostgres.NewSessionAccessProofService(store, oauthpostgres.SessionAccessProofConfig{
		Capabilities:  issuer,
		Preparation:   codec,
		ProofAudience: audience,
		ClientID:      "public-web",
		Resource:      fixture.oauth.Protocol.Resource,
		Scopes:        []string{"identity:read"},
		Lifetime:      40 * time.Second,
	})
	if err != nil {
		t.Fatal("compose private proof owner", err)
	}
	request := oauthpostgres.SessionAccessProofRequest{
		TenantID:   fixture.tenant,
		Session:    fixture.browser,
		CSRF:       fixture.csrf,
		Origin:     fixture.oauth.Protocol.Issuer.String(),
		Network:    "192.0.2.1",
		RequestKey: privateProofRequestKey(t, "private-session-proof-first"),
	}
	return owner, issuer, request
}

type privateProofFixturePolicy struct{ baselineEvaluator }

func (e *privateProofFixturePolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	if r.Tenant == baselineTenant && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID != "" {
		for _, op := range []authorization.Action{"identity.oauth-server.session-token-prepare", "identity.oauth-server.session-token"} {
			request := r.Action == op && r.Resource.Type == "identity.request-admission" && r.Resource.ID == authorization.ResourceID(op)
			self := (r.Action == op || r.Action == op+".recover") && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(r.Subject.ID)
			if request || self {
				if err := ctx.Err(); err != nil {
					return authorization.Decision{}, err
				}
				return authorization.Decision{Outcome: authorization.Allow}, nil
			}
		}
	}
	return e.baselineEvaluator.Evaluate(ctx, r)
}

func configurePrivateProofFixturePolicy(t *testing.T, f *authenticatedPasswordFixture) {
	t.Helper()
	policy := *f.oauth.Coordinator.AdmissionPolicy
	snapshot, err := authorization.NewSnapshot(authorization.Revision(policy.PolicyVersion), authorization.DenyOverrides,
		authorization.PolicyDefinition{ID: "oauth-consumer", Revision: authorization.Revision(policy.PolicyVersion), Evaluator: &privateProofFixturePolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	policy.Authorization, err = authorization.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	f.oauth.Coordinator.AdmissionPolicy = &policy
	f.oauth.Coordinator.QueryPolicy = &policy
	f.oauth.RequestKeys.Policy = policy
}

func privateProofRequestKey(t *testing.T, raw string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func nativeSessionAccessCapabilityIssuer(t *testing.T, owner oauth.Issuer) (*capabilitypg.Issuer, *capabilitypg.IssuancePreparationCodec, string) {
	t.Helper()
	const audience = "native-private-session-token"
	var material, replay, envelopeKey [32]byte
	if _, err := rand.Read(material[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(replay[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(envelopeKey[:]); err != nil {
		t.Fatal(err)
	}
	signer, err := capability.NewHMACSHA256Signer("private-session-token", material[:])
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(material[:])
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := capability.NewKeySet([]capability.Key{{Issuer: owner.String(), ID: "private-session-token", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := capabilitypg.NewIssuer(capabilitypg.IssuerConfig{
		Crypto:                  capability.ServiceConfig{Issuer: owner.String(), Signer: signer, Resolver: resolver, Clock: time.Now, Limits: capability.DefaultLimits()},
		Audience:                audience,
		CurrentReplayKeyVersion: 1,
		RetainedReplayKeys:      map[uint32][32]byte{1: replay},
		PreparationTimeout:      time.Second,
	})
	if err != nil {
		t.Fatal("construct native one-use issuer", err)
	}
	codec, err := capabilitypg.NewIssuancePreparationCodec(issuer, capabilitypg.IssuancePreparationConfig{
		Deployment: "native-test", ActiveEnvelopeKey: "private-proof-verify",
		EnvelopeKeys:     map[string][]byte{"private-proof-verify": envelopeKey[:]},
		VerificationKeys: []capabilitypg.PreparationVerificationKey{{ID: "private-session-token", HMAC: material[:]}},
		Clock:            time.Now,
	})
	if err != nil {
		t.Fatal("configure original proof checkpoint", err)
	}
	return issuer, codec, audience
}

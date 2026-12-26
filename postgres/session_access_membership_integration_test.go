//go:build integration && oauthflow

package oauthpostgres_test

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5/stdlib"
)

type nativeMembershipSelectionPolicy struct{ base authorization.Service }

func (p nativeMembershipSelectionPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	r := c.Request
	if r.Tenant == baselineTenant && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID != "" && r.Action == authorization.Action(organization.ActiveSet) {
		if r.Resource.Type == "organization" || r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(r.Subject.ID) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: c.PolicyRevision}, ctx.Err()
		}
	}
	return p.base.Decide(ctx, c)
}

func selectNativeMembershipSession(t *testing.T, f organizationKeyExchangeFixture) {
	t.Helper()
	base := f.h.f
	db := stdlib.OpenDB(*base.pool.Raw().Config().ConnConfig)
	defer db.Close()
	applyOrganizationExchangeHistory(t, base.ctx, db, "m33_session_organization_selection", sessionpg.OrganizationSelectionMigrationSource{Schema: "session_store", Version: 1})
	repository, err := organizationpg.NewRepository(base.pool, organizationpg.Config{MaximumDuration: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	profile := sessionpg.OrganizationPasswordSessionAdmission{Profile: base.oauth.Session.Profile, Authority: repository}
	sessions, err := sessionpg.NewSelectedSessionService(base.pool, sessionpg.SelectedSessionServiceConfig{Repository: base.oauth.Session.Repository, Validation: base.oauth.Session.Validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{Verified: &profile.Profile}, OrganizationPassword: &profile}})
	if err != nil {
		t.Fatal(err)
	}
	policy := nativeMembershipSelectionPolicy{base: base.oauth.Coordinator.AdmissionPolicy.Authorization}
	participant, err := organizationpg.NewContributor(repository, organizationpg.ContributorConfig{Session: base.oauth.Session.Repository, Profile: profile.Profile,
		LookupKeys: f.h.sourceConfig.LookupKeys, PolicyID: "m33-member-selection", PolicyVersion: 9, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, ActiveOrganization: true})
	if err != nil {
		t.Fatal(err)
	}
	directory, err := kernel.NewRepository(base.pool, kernel.Config{MaximumDuration: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, audits, outbox, f.h.sourceConfig.Counters, participant})
	if err != nil {
		t.Fatal(err)
	}
	query := *base.oauth.Coordinator.QueryPolicy
	query.Authorization = policy
	coordinatorConfig := base.oauth.Coordinator
	coordinatorConfig.QueryPolicy, coordinatorConfig.AdmissionPolicy = &query, &query
	coordinator, err := kernel.NewCoordinator(base.pool, registry, coordinatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	service, err := organizationpg.NewService(participant, organizationpg.ServiceConfig{Core: organization.Config{Clock: clock.System{}, MaximumDuration: 4 * time.Second, PolicyID: "m33-member-selection", PolicyVersion: 9, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000,
		ValidateCanonicalID: func(ctx context.Context, id organization.ID) error {
			_, err := identity.ParseSubjectID(string(id))
			return errors.Join(ctx.Err(), err)
		}},
		Sessions: sessions, Authorization: policy, Risk: f.h.sourceConfig.Counters, Coordinator: coordinator, Registry: registry})
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(f.h.manager.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	original, err := sessions.Get(base.ctx, session.GetRequest{TenantID: base.tenant, Credential: credential})
	if err != nil || original.ValidateAt(time.Now()) != nil {
		t.Fatal("actual original password bearer", err)
	}
	spec, _ := original.Session.Bindings()
	prepared, err := service.PrepareActiveOrganization(base.ctx, organization.ActiveOrganizationRequest{Authentication: organization.Authentication{TenantID: base.tenant, Bearer: f.h.manager.Bearer}, CommandID: organizationExchangeCommand(t), SessionID: spec.SessionID, OrganizationID: f.id, CorrelationID: "native-member-session"}, "192.0.2.1")
	if err != nil {
		t.Fatal("prepare actual native organization selection", err)
	}
	if result, err := service.Execute(base.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit actual native organization selection", err)
	}
}

func TestNativeMembershipSessionAccessUsesActualMemberAndIrrevocableWarmDeadline(t *testing.T) {
	organizationFixture := organizationAPIKeyExchangeFixture(t)
	f := organizationFixture.h.f
	// Reuse the genuine organization/members, not the key fixture's separate
	// API-key-only server selection. This test configures only its public human
	// client; organization-owned keys retain their original independent owner.
	for _, client := range f.oauth.Protocol.Clients {
		if client.ID == "public-web" {
			f.oauth.Protocol.Clients = []oauth.Client{client}
			break
		}
	}
	f.oauth.Protocol.ClientSecrets = nil
	f.oauth.Protocol.APIKeyExchange = nil
	f.oauth.Protocol.OwningClientIntrospection = false
	issuerClock := &organizationOutageVerifierClock{}
	f.oauth.Protocol.Clock = issuerClock
	f.oauth.ConsentManagement = true
	configurePrivateProofFixturePolicy(t, &f)
	pool, queries, closePool := resourceCacheObservedPool(t, f)
	defer closePool()
	f.pool = pool
	base := oauthpostgres.OrganizationAPIKeyExchangeMigrationSource{Base: oauthpostgres.APIKeyExchangeMigrationSource{Base: oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000}, Schema: "oauth_store", Version: 7200}, Schema: "oauth_store", Version: 7400}
	consent := oauthpostgres.ConsentMigrationSource{Base: base, Schema: "oauth_store", Version: 7500}
	signing := oauthpostgres.SigningMigrationSource{Base: consent, Schema: "oauth_store", Version: 7501}
	access := oauthpostgres.SessionAccessMigrationSource{Base: signing, Schema: "oauth_store", Version: 7502}
	membership := oauthpostgres.SessionAccessMembershipMigrationSource{Base: access, Schema: "oauth_store", Version: 7503}
	core, _, _, store, key := oidcFixtureWithLifecycle(t, &f, clock.System{}, nil, membership)
	consentedCode(t, f, core)
	selectNativeMembershipSession(t, organizationFixture)
	capabilities, codec, audience := nativeSessionAccessCapabilityIssuer(t, f.oauth.Protocol.Issuer)
	proofConfig := oauthpostgres.SessionAccessProofConfig{Capabilities: capabilities, Preparation: codec, ProofAudience: audience,
		ClientID: "public-web", Resource: f.oauth.Protocol.Resource, Scopes: []string{"identity:read"}, Lifetime: 40 * time.Second}
	proofs, err := oauthpostgres.NewHumanMembershipSessionAccessProofService(store, proofConfig, organizationFixture.id)
	if err != nil {
		t.Fatal(err)
	}
	request := oauthpostgres.SessionAccessProofRequest{TenantID: f.tenant, Session: organizationFixture.h.manager.Bearer, Origin: f.oauth.Protocol.Issuer.String(), Network: "192.0.2.1", RequestKey: privateProofRequestKey(t, "member-session-proof")}
	cookieRequest := request
	cookieRequest.Session = f.browser
	if out, err := proofs.Prepare(f.ctx, cookieRequest); err == nil || out.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("cookie custody was reclassified as a selected member bearer", err)
	}
	cookieRequest.CSRF = f.csrf
	if out, err := proofs.Prepare(f.ctx, cookieRequest); err == nil || out.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("cookie/CSRF custody entered the explicit bearer profile", err)
	}
	ordinary, err := oauthpostgres.NewSessionAccessProofService(store, proofConfig)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := ordinary.Prepare(f.ctx, request); err == nil || out.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("ordinary cookie profile accepted selected bearer", err)
	}
	foreign, err := oauthpostgres.NewHumanMembershipSessionAccessProofService(store, proofConfig, "foreign-organization")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := foreign.Prepare(f.ctx, request); err == nil || out.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("foreign organization selected the actual member", err)
	}
	prepared, err := proofs.Prepare(f.ctx, request)
	if err != nil || prepared.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual selected member did not commit one-use proof", err)
	}
	authority, err := oauth.NewSigningAuthority(issuerClock, f.oauth.Protocol.AccessTTL)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := oauth.NewSigningService(authority, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Install(f.ctx, "initial", key); err != nil {
		t.Fatal(err)
	}
	if err := signer.Activate(f.ctx, "initial"); err != nil {
		t.Fatal(err)
	}
	var subjectKey, digestKey [32]byte
	if _, err := rand.Read(subjectKey[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(digestKey[:]); err != nil {
		t.Fatal(err)
	}
	owner, err := oauthpostgres.NewSessionAccessService(proofs, oauthpostgres.SessionAccessConfig{Signing: authority, Lifetime: time.Minute, SubjectKey: subjectKey, CurrentDigestVersion: 1, DigestKeys: map[uint32][32]byte{1: digestKey}})
	if err != nil {
		t.Fatal(err)
	}
	tokenRequest := oauthpostgres.SessionTokenRequest{SessionAccessProofRequest: request, Proof: prepared.Proof, ProofCommandID: prepared.Completion.CommandID, GrantID: prepared.GrantID}
	tokenRequest.RequestKey = privateProofRequestKey(t, "member-session-access")
	issued, err := owner.SessionToken(f.ctx, tokenRequest)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual member did not receive committed JWT", err)
	}
	wire, err := issued.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	scopes, _ := oauth.NewScopeCatalog([]string{"identity:read"})
	policy := oauth.HumanMembershipResourceVerificationConfig{Verification: oauth.ResourceVerificationConfig{Issuer: f.oauth.Protocol.Issuer, Environment: f.oauth.Protocol.Environment, TenantID: f.tenant, ClientID: "public-web", ClientVersion: 1, Resource: f.oauth.Protocol.Resource, Scopes: scopes, Clock: issuerClock, MaximumDuration: 4 * time.Second}, OrganizationID: apikey.OrganizationID(organizationFixture.id)}
	reader, err := oauthpostgres.NewHumanMembershipSessionAccessResourceReader(owner, policy)
	if err != nil {
		t.Fatal(err)
	}
	// An existing genuine human JWT from the ordinary cookie flow must not
	// acquire membership merely because the same human is now an org member.
	ordinaryRequest := oauthpostgres.SessionAccessProofRequest{TenantID: f.tenant, Session: f.browser, CSRF: f.csrf, Origin: request.Origin, Network: request.Network, RequestKey: privateProofRequestKey(t, "ordinary-human-proof")}
	ordinaryProof, err := ordinary.Prepare(f.ctx, ordinaryRequest)
	if err != nil {
		t.Fatal("ordinary cookie proof remains usable", err)
	}
	ordinaryOwner, err := oauthpostgres.NewSessionAccessService(ordinary, oauthpostgres.SessionAccessConfig{Signing: authority, Lifetime: time.Minute, SubjectKey: subjectKey, CurrentDigestVersion: 1, DigestKeys: map[uint32][32]byte{1: digestKey}})
	if err != nil {
		t.Fatal(err)
	}
	ordinaryTokenRequest := oauthpostgres.SessionTokenRequest{SessionAccessProofRequest: ordinaryRequest, Proof: ordinaryProof.Proof, ProofCommandID: ordinaryProof.Completion.CommandID, GrantID: ordinaryProof.GrantID}
	ordinaryTokenRequest.RequestKey = privateProofRequestKey(t, "ordinary-human-access")
	ordinaryIssued, err := ordinaryOwner.SessionToken(f.ctx, ordinaryTokenRequest)
	if err != nil {
		t.Fatal("ordinary cookie JWT remains usable", err)
	}
	ordinaryWire, err := ordinaryIssued.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadHumanMembershipResourceAccess(f.ctx, ordinaryWire); !errors.Is(err, oauth.ErrInvalidResourceToken) {
		t.Fatal("pre-existing human JWT was recast as member-bound", err)
	}
	if _, err := oauthpostgres.NewSessionAccessResourceVerifier(owner, policy.Verification); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("member-bound owner entered ordinary resource profile", err)
	}
	strict, err := oauth.NewSessionAccessHumanMembershipResourceVerifier(policy, reader)
	if err != nil {
		t.Fatal(err)
	}
	policy.Verification.Cache = oauth.ResourceCachePolicy{Capacity: 2, ClockUncertainty: time.Millisecond, DecisionRaceBudget: time.Millisecond}
	cached, err := oauth.NewSessionAccessHumanMembershipResourceVerifier(policy, reader)
	if err != nil {
		t.Fatal(err)
	}
	verify := oauth.ResourceVerifyRequest{AccessToken: wire, Scope: "identity:read"}
	principal, err := cached.Verify(f.ctx, verify)
	if err != nil || principal.Subject() != organizationFixture.h.user || principal.OrganizationID() != policy.OrganizationID || principal.RequireScope("identity:read") != nil {
		t.Fatal("native member JWT lost exact identity or current authority", err)
	}
	evidence := principal.MembershipEvidence()
	if evidence.ValidUntil.After(evidence.ReadStartedAt.Add(20*time.Second)) || !principal.ValidUntil().Before(issued.ExpiresAt) {
		t.Fatal("member evidence exceeded its original bounded window")
	}
	remove, err := organizationFixture.owner.PrepareRemoveMember(f.ctx, organization.MemberRequest{Authentication: organization.Authentication{TenantID: organizationFixture.manager.TenantID, Bearer: organizationFixture.manager.Bearer}, CommandID: organizationExchangeCommand(t), OrganizationID: organizationFixture.id, UserID: organizationFixture.h.user, OrganizationVersion: 2, MemberVersion: 1, CorrelationID: "native-member-removed"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := organizationFixture.owner.Execute(f.ctx, remove); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual native membership removal", err)
	}
	if out, err := strict.Verify(f.ctx, verify); err == nil || out.RequireScope("identity:read") == nil {
		t.Fatal("strict resource accepted removed member", err)
	}
	request.RequestKey = privateProofRequestKey(t, "removed-member-new-proof")
	if out, err := proofs.Prepare(f.ctx, request); err == nil || out.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("removed member obtained a fresh proof", err)
	}
	coldQueries := queries.queries.Load()
	for range 3 {
		warm, err := cached.Verify(f.ctx, verify)
		if err != nil || warm.MembershipEvidence() != evidence || warm.ValidUntil() != principal.ValidUntil() {
			t.Fatal("warm membership copy renewed original evidence", err)
		}
	}
	if queries.queries.Load() != coldQueries {
		t.Fatal("warm membership decision queried central authority")
	}
	issuerClock.at(principal.ValidUntil())
	if principal.RequireScope("identity:read") == nil {
		t.Fatal("copied member principal survived original cutoff")
	}
	if out, err := cached.Verify(f.ctx, verify); err == nil || out.RequireScope("identity:read") == nil {
		t.Fatal("warm member cache accepted past original cutoff after removal", err)
	}
	proveMembershipOrganizationDeletion(f.ctx, t, organizationFixture, prepared.GrantID)
}

// proveMembershipOrganizationDeletion runs the oauth-server consumer over
// the genuine membership session-access grant once the organization is
// archived: it revokes the grant and its tokens and acknowledges applied at
// the organization's credential epoch.
func proveMembershipOrganizationDeletion(ctx context.Context, t *testing.T, organizationFixture organizationKeyExchangeFixture, grant string) {
	t.Helper()
	f := organizationFixture.h.f
	var member bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM oauth_store.session_access_memberships WHERE grant_id=$1 AND organization_id=$2)`, grant, string(organizationFixture.id)).Scan(&member); err != nil || !member {
		t.Fatal("the session-access grant is not bound to the organization membership", err)
	}
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	applyOrganizationExchangeHistory(t, ctx, db, "oauth_organization_deletion_membership_index", oauthpostgres.OrganizationDeletionMembershipIndexMigrationSource{Schema: "oauth_store", Version: 1})
	_ = db.Close()
	consumer, err := oauthpostgres.NewOrganizationDeletionConsumer(ctx, f.pool, oauthpostgres.OrganizationDeletionConfig{Schema: "oauth_store", Consumer: oauthpostgres.OrganizationDeletionOAuthServerConsumerID, Membership: true, EvidenceKey: organizationDeletionKey(t), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.organizations SET state='archived' WHERE tenant_id=$1 AND organization_id=$2`, string(f.tenant), string(organizationFixture.id)); err != nil {
		t.Fatal("archive the organization", err)
	}
	got, err := applyOrganizationDeletion(t, ctx, organizationFixture, consumer, organizationDeletionScope(t, organizationFixture))
	record := got.Acknowledgement.Record()
	if err != nil || got.Remaining || record.ConsumerID != "oauth-server" || record.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the membership consumer did not acknowledge applied", got, err)
	}
	var active int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM oauth_store.grants g JOIN oauth_store.session_access_memberships m USING(grant_id) WHERE m.organization_id=$1 AND g.state='active')+
 (SELECT count(*) FROM oauth_store.artifacts a JOIN oauth_store.session_access_memberships m USING(grant_id) WHERE m.organization_id=$1 AND a.state='active')`, string(organizationFixture.id)).Scan(&active); err != nil || active != 0 {
		t.Fatal("membership grants or tokens stayed active", err, active)
	}
}

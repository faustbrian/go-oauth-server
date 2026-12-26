package oauthpostgres

import (
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

func nativeMembershipFixture(t *testing.T) (*Store, grantRecord, organization.CredentialAuthorityObservation) {
	t.Helper()
	store, grant, _ := sessionAccessScopeFixture(t)
	original, err := sessionpg.OriginalSessionFromFields(grant.Tenant, grant.User, grant.Source)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := original.Bindings()
	vector, _ := spec.Authority.Bindings()
	key, err := organization.OrganizationSessionScope(grant.Tenant, "organization-a")
	if err != nil {
		t.Fatal(err)
	}
	vector.ActiveOrganizationID = "organization-a"
	vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: key, Version: 7}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	grant.Source, err = sessionpg.OriginalSessionFields(selected)
	if err != nil {
		t.Fatal(err)
	}
	grant.ID, grant.CreatedAt, grant.ExpiresAt = "grant-a", spec.IssuedAt, spec.IssuedAt.Add(time.Minute)
	now := spec.IssuedAt.Add(time.Second)
	observation := organization.CredentialAuthorityObservation{TenantID: grant.Tenant, OrganizationID: "organization-a", Version: 7, CredentialVersion: 3,
		Actor:         organization.Member{TenantID: grant.Tenant, OrganizationID: "organization-a", UserID: grant.User, Role: organization.RoleMember, Active: true, Version: 5, AuthorizationVersion: 9},
		ReadStartedAt: now, VerifiedAt: now, ValidUntil: now.Add(20 * time.Second)}
	return store, grant, observation
}

func TestNativeMembershipSessionAccessSnapshotBindsOriginalEpochs(t *testing.T) {
	store, grant, observation := nativeMembershipFixture(t)
	if _, err := store.sessionAccessSnapshot(grant, "opaque-human", 1, 1); err == nil {
		t.Fatal("ordinary session JWT profile accepted an organization selection")
	}
	source, err := sessionAccessMembershipFromObservation(grant, observation, observation.VerifiedAt)
	if err != nil {
		t.Fatal("genuine exact member was denied", err)
	}
	grant.SessionMembership = &source
	claims, err := store.sessionAccessSnapshot(grant, "opaque-human", 1, 1)
	if err != nil || claims.Membership == nil || *claims.Membership != *claimMembership(&source) {
		t.Fatal("native JWT did not bind original membership and owner epochs", err)
	}
	wire, err := encodeSessionAccessClaims(claims)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeSessionAccessClaims(wire)
	if err != nil || !reflect.DeepEqual(decoded, claims) {
		t.Fatal("exact member claims did not round-trip", err)
	}
	baseline, err := store.sessionAccessScopeDigest(grant, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	changed := source
	changed.AuthorizationVersion++
	grant.SessionMembership = &changed
	if digest, err := store.sessionAccessScopeDigest(grant, 1, nil); err != nil || digest == baseline {
		t.Fatal("another member policy epoch could consume the original one-use proof", err)
	}
}

func TestNativeMembershipSessionAccessRejectsForeignRemovedAndRenewedEvidence(t *testing.T) {
	for name, mutate := range map[string]func(*organization.CredentialAuthorityObservation){
		"foreign tenant":                func(o *organization.CredentialAuthorityObservation) { o.TenantID = identity.TenantID("other-tenant") },
		"foreign organization":          func(o *organization.CredentialAuthorityObservation) { o.OrganizationID = "other-organization" },
		"foreign human":                 func(o *organization.CredentialAuthorityObservation) { o.Actor.UserID = "other-user" },
		"removed human":                 func(o *organization.CredentialAuthorityObservation) { o.Actor.Active = false },
		"changed original organization": func(o *organization.CredentialAuthorityObservation) { o.Version++ },
		"missing credential epoch":      func(o *organization.CredentialAuthorityObservation) { o.CredentialVersion = 0 },
		"missing member epoch":          func(o *organization.CredentialAuthorityObservation) { o.Actor.Version = 0 },
		"missing member policy":         func(o *organization.CredentialAuthorityObservation) { o.Actor.AuthorizationVersion = 0 },
		"renewed deadline":              func(o *organization.CredentialAuthorityObservation) { o.ValidUntil = o.ValidUntil.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			_, grant, observation := nativeMembershipFixture(t)
			now := observation.VerifiedAt
			mutate(&observation)
			if _, err := sessionAccessMembershipFromObservation(grant, observation, now); err == nil {
				t.Fatal("foreign, removed or renewed membership entered issuance")
			}
		})
	}
}

func TestNativeMembershipResourceEvidenceKeepsOriginalWindowAndEpochs(t *testing.T) {
	_, grant, original := nativeMembershipFixture(t)
	source, err := sessionAccessMembershipFromObservation(grant, original, original.VerifiedAt)
	if err != nil {
		t.Fatal(err)
	}
	grant.SessionMembership = &source
	now := original.VerifiedAt.Add(10 * time.Second)
	evidence, err := sessionAccessMembershipEvidence(grant, original, now)
	if err != nil || evidence.ReadStartedAt != original.ReadStartedAt || evidence.VerifiedAt != original.VerifiedAt || evidence.ValidUntil != original.ValidUntil {
		t.Fatal("copying owner evidence renewed its source window", err)
	}
	copy := original
	copy.Actor.AuthorizationVersion++
	if _, err := sessionAccessMembershipEvidence(grant, copy, now); err == nil {
		t.Fatal("current policy replaced the grant's original epoch")
	}
	if _, err := sessionAccessMembershipEvidence(grant, original, original.ValidUntil); err == nil {
		t.Fatal("exclusive original deadline was renewed")
	}
}

func TestNativeMembershipObservationRetainsSubmicrosecondClockPrecision(t *testing.T) {
	store, grant, observation := nativeMembershipFixture(t)
	now := observation.VerifiedAt.Add(731 * time.Nanosecond)
	store.config.Protocol.Clock = deviceInvocationClock{now: now}
	observation.VerifiedAt = now
	if _, err := sessionAccessMembershipFromObservation(grant, observation, store.membershipObservationTime()); err != nil {
		t.Fatal("current native nanosecond owner evidence was mistaken for a future observation", err)
	}
	if got := store.membershipObservationTime(); got != now {
		t.Fatal("membership validation rounded the configured authority clock", got, now)
	}
}

package oauthpostgres

import (
	"context"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// Only the primary storage port is fixed here. The real session service owns
// digest possession checks and opaque GetResult acceptance-time custody. The
// separate PostgreSQL journey proves actual native organization authentication.
type membershipTimeSessionReader struct {
	record session.Session
	now    time.Time
}

func (r membershipTimeSessionReader) ObserveSession(ctx context.Context, _ session.SessionLookup) (session.SessionObservation, error) {
	spec, err := r.record.Bindings()
	if err != nil {
		return session.SessionObservation{}, err
	}
	return session.SessionObservation{Session: r.record, Current: spec.Authority, Active: true, ReadStartedAt: r.now, ValidUntil: r.now.Add(20 * time.Second)}, ctx.Err()
}

func TestNativeMembershipSessionObservationRetainsAcceptedAtPrecision(t *testing.T) {
	store, grant, membership := nativeMembershipFixture(t)
	now := membership.VerifiedAt.Add(731 * time.Nanosecond)
	clock := deviceInvocationClock{now: now}
	store.config.Protocol.Clock = clock
	original, err := sessionpg.OriginalSessionFromFields(grant.Tenant, grant.User, grant.Source)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := original.Bindings()
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	material := make([]byte, 32)
	material[0] = 9
	key, err := session.NewDigestKey(1, material)
	if err != nil {
		t.Fatal(err)
	}
	spec.Lookup, err = token.Digest(key, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := session.NewOrganizationBearerProfileSessionService(membershipTimeSessionReader{record: record, now: now},
		session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}},
		[]session.AuthenticationKind{session.AuthenticationVerified}, "native-member-time")
	if err != nil {
		t.Fatal(err)
	}
	observed, err := reader.Get(t.Context(), session.GetRequest{TenantID: spec.TenantID, Credential: credential})
	if err != nil || observed.ValidateAt(now) != nil {
		t.Fatal("real session service did not retain accepted-at custody", err)
	}
	if observed.ValidateAt(store.now()) == nil {
		t.Fatal("fixture did not establish the fractional accepted-at boundary")
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	bearer := auth.NewBearerCredential(wire)
	proofs := &SessionAccessProofService{store: store, membership: &sessionAccessMembershipPolicy{organization: membership.OrganizationID, sessions: reader}}
	t.Run("native session read", func(t *testing.T) {
		if got, err := proofs.readPrivateSession(t.Context(), SessionAccessProofRequest{TenantID: spec.TenantID, Session: bearer}); err != nil || got.ValidateAt(now) != nil {
			t.Fatal("selected native read rounded away its opaque accepted-at instant", err)
		}
	})
	t.Run("proof freshness", func(t *testing.T) {
		if _, err := proofs.proofLifetime(observed, store.now()); err != nil {
			t.Fatal("selected native proof freshness used a persisted rounded instant", err)
		}
	})
	t.Run("same source possession", func(t *testing.T) {
		source, err := sessionpg.OriginalSessionFields(record)
		if err != nil {
			t.Fatal(err)
		}
		operation := sessionProofOperation()
		commandID, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		binding := identity.CommandBinding{CommandID: commandID, TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, RecordID: "grant-a", PolicyID: "time-profile", PolicyVersion: 1, CorrelationID: "time-regression"}
		command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: source}, bearer)
		if err != nil {
			t.Fatal(err)
		}
		store.config.Session.Validation.LookupKeys = []session.DigestKey{key}
		phase := &phase{store: store, command: command, observation: observed, sessionProof: &sessionProofPhase{owner: proofs}, input: phaseInput{Grant: grantRecord{Source: source}}}
		if err := phase.checkBrowser(record); err != nil {
			t.Fatal("selected same-source possession rounded away accepted-at custody", err)
		}
	})
	t.Run("original exclusive cutoff", func(t *testing.T) {
		// The real session service rounds its admission deadline down to the
		// microsecond, so the window ends on a whole microsecond while the
		// clock still reads nanoseconds. Every instant from the deadline on,
		// including one a nanosecond short of the next microsecond, must deny:
		// the membership observation clock is not rounded back inside it.
		deadline := observed.ValidUntil()
		if deadline.Nanosecond()%1000 != 0 || !deadline.Before(now.Add(20*time.Second)) {
			t.Fatal("real session service did not round the admission deadline down to the microsecond", deadline)
		}
		for _, at := range []time.Time{deadline, deadline.Add(999 * time.Nanosecond)} {
			store.config.Protocol.Clock = deviceInvocationClock{now: at}
			if got := proofs.observationTime(); !got.Equal(at) {
				t.Fatal("membership observation clock rounded the native instant", got, at)
			}
			if _, err := proofs.proofLifetime(observed, proofs.observationTime()); err == nil {
				t.Fatal("rounding extended the original native session deadline", at)
			}
			if got, err := proofs.readPrivateSession(t.Context(), SessionAccessProofRequest{TenantID: spec.TenantID, Session: bearer}); err == nil || got.Authenticated {
				t.Fatal("native session read renewed the original positive window", at, err)
			}
		}
		store.config.Protocol.Clock = deviceInvocationClock{now: deadline.Add(-time.Nanosecond)}
		if _, err := proofs.proofLifetime(observed, proofs.observationTime()); err != nil {
			t.Fatal("the last instant inside the native window was denied", err)
		}
	})
}

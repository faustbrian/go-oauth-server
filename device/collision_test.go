package device

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

type knownCodeCollision struct{}

func (knownCodeCollision) Error() string                        { return "known noncommitted device code collision" }
func (knownCodeCollision) DeviceCodeCollisionBinding() [32]byte { return [32]byte{1} }

type collisionClock struct{ time.Time }

func (c collisionClock) Now() time.Time { return c.Time }

func TestDeviceCollisionRegeneratesOnceBeforeRevealWithoutRebinding(t *testing.T) {
	now := time.Now()
	s := &Service{config: Config{VerificationURI: "https://issuer.example/device", VerificationURICompleteBytes: 512, PollInterval: 5 * time.Second}, profile: oauth.DeviceConfigurationProjection{Clock: collisionClock{now}}}
	for _, secondCollision := range []bool{false, true} {
		calls := 0
		var original oauth.DeviceExecution
		out, err := s.issueWithCodes(t.Context(), oauth.DeviceExecution{Action: oauth.DeviceIssue, Policy: s.config, Network: "192.0.2.1"}, func(_ context.Context, e oauth.DeviceExecution) (oauth.DeviceResult, error) {
			calls++
			if calls == 1 {
				original = e
				if e.ExpectedIssuanceBinding != ([32]byte{}) {
					t.Fatal("ordinary issuance carried retry authority")
				}
				return oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeNotCommitted}}, knownCodeCollision{}
			}
			if e.GeneratedUserCode == original.GeneratedUserCode || e.GeneratedDeviceCode == original.GeneratedDeviceCode || e.Network != original.Network || e.Policy != original.Policy || e.ExpectedIssuanceBinding != ([32]byte{1}) {
				t.Fatal("retry reused custody or changed the original native expectation")
			}
			if secondCollision {
				return oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeNotCommitted}}, knownCodeCollision{}
			}
			return oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted}, DeviceCode: e.GeneratedDeviceCode, UserCode: e.GeneratedUserCode, ExpiresAt: now.Add(time.Minute), Interval: s.config.PollInterval}, nil
		})
		if calls != 2 {
			t.Fatal("collision regeneration was not bounded to one retry")
		}
		if secondCollision {
			if !errors.Is(err, ErrUnavailable) || out.UserCode != "" {
				t.Fatal("exhausted collision revealed credentials", err)
			}
		} else if err != nil || out.UserCode == "" {
			t.Fatal("known-noncommitted collision did not reveal the fresh committed pair", err)
		} else if _, err := out.DeviceCode.Reveal(); err != nil {
			t.Fatal("committed retry custody was consumed before delivery", err)
		}
	}
}

func TestDeviceCollisionNeverRetriesAmbiguousDeniedOrGenericFailures(t *testing.T) {
	for _, test := range []struct {
		name    string
		outcome identity.CommitOutcome
		err     error
	}{
		{"unknown collision", identity.CommitOutcomeUnknown, knownCodeCollision{}},
		{"committed collision", identity.CommitOutcomeCommitted, knownCodeCollision{}},
		{"denied collision", identity.CommitOutcomeNotCommitted, errors.Join(knownCodeCollision{}, oauth.ErrAccessDenied)},
		{"canceled collision", identity.CommitOutcomeNotCommitted, errors.Join(knownCodeCollision{}, context.Canceled)},
		{"generic conflict", identity.CommitOutcomeNotCommitted, identity.ConflictError{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := &Service{config: Config{VerificationURI: "https://issuer.example/device", VerificationURICompleteBytes: 512}}
			calls := 0
			out, err := s.issueWithCodes(t.Context(), oauth.DeviceExecution{Action: oauth.DeviceIssue}, func(context.Context, oauth.DeviceExecution) (oauth.DeviceResult, error) {
				calls++
				return oauth.DeviceResult{Completion: oauth.Completion{Outcome: test.outcome}}, test.err
			})
			if err == nil || calls != 1 || out.UserCode != "" {
				t.Fatal("failed issuance regenerated or revealed custody", err)
			}
		})
	}
}

func TestDeviceCollisionRequiresFreshKnownNoncommit(t *testing.T) {
	for _, test := range []struct {
		name                              string
		outcome                           identity.CommitOutcome
		replayed, canceled, wantCollision bool
	}{
		{"known noncommit", identity.CommitOutcomeNotCommitted, false, false, true},
		{"unknown", identity.CommitOutcomeUnknown, false, false, false},
		{"committed", identity.CommitOutcomeCommitted, false, false, false},
		{"replayed", identity.CommitOutcomeNotCommitted, true, false, false},
		{"canceled", identity.CommitOutcomeNotCommitted, false, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			_, err := (&Service{}).executeWith(ctx, oauth.DeviceExecution{Action: oauth.DeviceIssue}, func(context.Context, oauth.DeviceExecution) (oauth.DeviceResult, error) {
				if test.canceled {
					cancel()
				}
				return oauth.DeviceResult{Completion: oauth.Completion{Outcome: test.outcome, Replayed: test.replayed}}, knownCodeCollision{}
			})
			var collision interface{ DeviceCodeCollisionBinding() [32]byte }
			if errors.As(err, &collision) != test.wantCollision {
				t.Fatal("collision retry evidence did not match exact completion")
			}
		})
	}
}

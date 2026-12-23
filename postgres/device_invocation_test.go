package oauthpostgres

import (
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

type deviceInvocationClock struct{ now time.Time }

func (c deviceInvocationClock) Now() time.Time { return c.now }

func TestNativeDeviceInvocationOnlyDeliversAcknowledgedFreshOutput(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	wire := strings.Repeat("A", 43)
	for _, action := range []struct {
		name  string
		value oauth.DeviceAction
	}{{"issue", oauth.DeviceIssue}, {"poll", oauth.DevicePoll}} {
		for _, state := range []struct {
			name    string
			outcome identity.CommitOutcome
			applied bool
			deliver bool
		}{
			{"fresh-commit", identity.CommitOutcomeCommitted, true, true},
			{"historical-commit", identity.CommitOutcomeCommitted, false, false},
			{"lost-acknowledgement", identity.CommitOutcomeUnknown, true, false},
			{"rollback", identity.CommitOutcomeNotCommitted, true, false},
			{"pending", identity.CommitOutcomeInProgress, true, false},
		} {
			t.Run(action.name+"/"+state.name, func(t *testing.T) {
				s := &Store{config: Config{Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Clock: deviceInvocationClock{now}}}}
				p := &phase{store: s, applied: state.applied, output: preparedOutput{
					DeviceCodes: &devicePreparation{Wire: wire, UserCode: "BCDF-GHJK"},
					Artifacts: []generatedArtifact{
						{Kind: oauth.TokenAccess, Wire: wire, ExpiresAt: now.Add(time.Minute)},
						{Kind: oauth.TokenRefresh, Wire: wire, ExpiresAt: now.Add(time.Hour)},
					},
				}}
				in := deviceInvocation{client: oauth.Client{Resource: "https://resource.example"}, command: "original-command", mutation: deviceMutation{
					Action: action.value, Condition: oauth.DeviceSucceeded,
					Before: deviceRecord{Details: deviceDetails{Scopes: []string{"identity:read"}}},
					After:  deviceRecord{ExpiresAt: now.Add(time.Minute), Interval: 5 * time.Second},
				}}
				completion := oauth.Completion{Outcome: state.outcome, CommandID: in.command, Replayed: !state.applied}
				out, err := p.deviceResult(in, oauth.DeviceResult{Completion: completion})
				if err != nil || out.Completion != completion {
					t.Fatal("result changed durability metadata", err)
				}
				_, codeErr := out.DeviceCode.Reveal()
				_, accessErr := out.Tokens.AccessToken.Reveal()
				_, refreshErr := out.Tokens.RefreshToken.Reveal()
				if action.value == oauth.DeviceIssue {
					if (codeErr == nil) != state.deliver || (out.UserCode != "") != state.deliver || accessErr == nil || refreshErr == nil {
						t.Fatal("device issuance escaped acknowledged fresh output gate")
					}
				} else {
					if codeErr == nil || out.UserCode != "" || (accessErr == nil) != state.deliver || (refreshErr == nil) != state.deliver {
						t.Fatal("device token delivery escaped acknowledged fresh output gate")
					}
					if state.deliver {
						out.Tokens.Scopes[0] = "changed"
						if in.mutation.Before.Details.Scopes[0] != "identity:read" {
							t.Fatal("returned token scopes alias original device authority")
						}
					}
				}
			})
		}
	}
}

func TestNativeDeviceInvocationCannotDeliverExpiredDeviceCodes(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	for _, expiry := range []time.Time{now.Add(-time.Microsecond), now} {
		s := &Store{config: Config{Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Clock: deviceInvocationClock{now}}}}
		p := &phase{store: s, applied: true, output: preparedOutput{DeviceCodes: &devicePreparation{Wire: strings.Repeat("A", 43), UserCode: "BCDF-GHJK"}}}
		in := deviceInvocation{mutation: deviceMutation{Action: oauth.DeviceIssue, After: deviceRecord{ExpiresAt: expiry}}}
		out, err := p.deviceResult(in, oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted}})
		if !errors.Is(err, oauth.ErrUnavailable) || out.UserCode != "" || !out.ExpiresAt.IsZero() {
			t.Fatal("expired codes became deliverable", err)
		}
		if _, err := out.DeviceCode.Reveal(); err == nil {
			t.Fatal("expired device credential escaped")
		}
	}
}

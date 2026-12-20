package oauthpostgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestDevicePreparedCollisionNotCommittedDoesNotPermitRegeneration(t *testing.T) {
	// Admission passed and preparation already committed. A later uniqueness
	// conflict can abort protected Work as NotCommitted, but that is not primary
	// absence and must never authorize a new issuance/custody pair.
	p := &phase{store: &Store{}, device: &deviceParticipant{codeCollision: true}, input: phaseInput{Device: &deviceMutation{Action: oauth.DeviceIssue}}, output: preparedOutput{Generation: 1}}
	result := identity.CommandResult{Outcome: identity.CommitOutcomeNotCommitted}
	if hint := p.deviceCollisionRetry(t.Context(), result, identity.ConflictError{}, [32]byte{1}); hint != nil {
		t.Fatal("late prepared collision emitted a regeneration hint without authoritative absence")
	}
}

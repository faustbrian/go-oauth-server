package oauthpostgres

import (
	"context"
	"encoding/json"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

// The error contains no codes or authorization claims. Only acknowledged
// rollback after a native uniqueness check creates this restrictive retry hint.
type deviceCodeCollisionError struct{ binding [32]byte }

func (deviceCodeCollisionError) Error() string                          { return "device code collision before commitment" }
func (deviceCodeCollisionError) Unwrap() error                          { return oauth.ErrUnavailable }
func (e deviceCodeCollisionError) DeviceCodeCollisionBinding() [32]byte { return e.binding }

func (p *phase) deviceCollisionRetry(ctx context.Context, result identity.CommandResult, err error, binding [32]byte) error {
	absenceProved := p.device.codeCollision && p.store.deviceCollisionAbsent(ctx, p, result, err)
	if !absenceProved || ctx.Err() != nil {
		return nil
	}
	return deviceCodeCollisionError{binding: binding}
}

func (s *Store) deviceCollisionAbsent(ctx context.Context, p *phase, result identity.CommandResult, err error) bool {
	// Only the coordinator's direct conflict can support this absence proof;
	// matching a wrapped error would widen the existing retry authority.
	exactConflict := reflect.TypeOf(err) == reflect.TypeFor[identity.ConflictError]()
	if ctx.Err() != nil || p.input.Device.Action != oauth.DeviceIssue || p.applied || p.observedHistory || p.output.Generation != 0 || result.Outcome != identity.CommitOutcomeInvalid || !exactConflict {
		return false
	}
	// The coordinator rejects duplicates in input admission, before it commits
	// preparation. startFeaturePreparation promotes rollback failure to Unknown;
	// Invalid alone is not proof. Require its authorized primary absence read
	// as well, never reinterpret an unknown, committed or generic conflict.
	admission, observeErr := p.coordinator.ObserveCommandAdmission(ctx, p.query(), p.caller())
	return observeErr == nil && ctx.Err() == nil && admission.Validate() == nil && admission.Absent
}

func (s *Store) deviceIssuanceBinding(in deviceInvocation) ([32]byte, error) {
	r := in.mutation.After
	var credentialVersion uint64
	if in.authentication != nil {
		credentialVersion = in.authentication.Version
	}
	wire, err := json.Marshal(struct {
		Details           deviceDetails
		Subject           *DeviceIssuanceSubject
		CredentialVersion uint64
	}{r.Details, in.mutation.Issuance, credentialVersion})
	if err != nil {
		return [32]byte{}, oauth.ErrUnavailable
	}
	defer clear(wire)
	return s.intent("device-collision-binding-v1", string(r.Tenant), r.ClientID, in.network, string(wire)), nil
}

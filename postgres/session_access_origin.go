package oauthpostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// requireSessionAccessOrigin is a read of immutable operation provenance, not
// session validity or permission to consume. A separate capability operation
// authenticates the signed proof and its durable, unused issuance; Work alone
// can consume it while current session and consent fences hold.
func (p *phase) requireSessionAccessOrigin(ctx context.Context, origin identity.CommandID) error {
	consuming := p.input.Binding
	query := identity.RecoveryQuery{
		CommandID:   origin,
		TenantID:    consuming.TenantID,
		UserID:      consuming.UserID,
		ActorID:     consuming.ActorID,
		ActorKind:   consuming.ActorKind,
		OperationID: sessionAccessProofOperation,
		RecordID:    consuming.RecordID,
	}
	caller := p.caller()
	caller.Request.Action = authorization.Action(query.OperationID)
	issued, err := p.coordinator.QueryCommand(ctx, query, caller)
	if err != nil {
		return err
	}
	if issued.Outcome != identity.CommitOutcomeCommitted || issued.Feature == nil || *issued.Feature != sessionProofOperation() {
		return identity.ForbiddenError{}
	}
	return nil
}

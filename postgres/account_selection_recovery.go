package oauthpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

// Approved metadata recovery authenticates both ordinary cookies; an unbound
// decline instead authenticates only original A. Neither invokes SelectActive,
// reconstructs a handoff or reveals credentials. Encrypted original custody
// locates A; only authenticated preparation establishes selected B and source.
func (s *Store) accountSelectionRecoveryPhase(ctx context.Context, request RecoveryRequest, client oauth.Client, target artifactRecord, original session.GetResult) (*phase, session.GetResult, error) {
	declined := s.declinedPairwiseSelection(target)
	if request.CommandID != target.Transition || !s.accountSelectionSubjectAllowed(client) || target.Grant.Tenant != request.TenantID {
		return nil, session.GetResult{}, oauth.ErrAccessDenied
	}
	if !declined && request.AccountSelectionSession.Token() == "" {
		return nil, session.GetResult{}, oauth.ErrAccessDenied
	}
	custody, err := s.openAccountSelection(ctx, target)
	if err != nil {
		return nil, session.GetResult{}, err
	}
	defer clear(custody.SelectionKey[:])
	current, err := sessionpg.OriginalSessionFields(original.Session)
	stored, e := sessionpg.OriginalSessionFields(custody.Original)
	if err != nil || e != nil || !sameJSON(current, stored) {
		return nil, session.GetResult{}, oauth.ErrAccessDenied
	}
	originalBindings, err := custody.Original.Bindings()
	if err != nil {
		return nil, session.GetResult{}, oauth.ErrAccessDenied
	}
	if declined {
		if request.AccountSelectionSession.Token() != "" || !sameJSON(target.Grant.Source, stored) || target.Grant.User != originalBindings.UserID {
			return nil, session.GetResult{}, oauth.ErrAccessDenied
		}
		p := s.targetPhase(target, client, approveInteraction, request.OperationID, request.CommandID, s.intent("recover"), "")
		p.metadataRecovery = true
		return p, session.GetResult{}, nil
	}
	selectedRequest := request
	selectedRequest.Session = request.AccountSelectionSession
	selected, err := s.recoverySession(ctx, selectedRequest)
	if err != nil {
		return nil, session.GetResult{}, err
	}
	chosen, err := selected.Session.Bindings()
	if err != nil {
		return nil, session.GetResult{}, oauth.ErrAccessDenied
	}
	fields, err := sessionpg.OriginalSessionFields(selected.Session)
	if err != nil {
		return nil, session.GetResult{}, oauth.ErrAccessDenied
	}
	if target.Grant.Version == 1 {
		if !sameJSON(target.Grant.Source, stored) {
			return nil, session.GetResult{}, oauth.ErrAccessDenied
		}
	} else if target.Grant.User != chosen.UserID || !sameJSON(target.Grant.Source, fields) {
		return nil, session.GetResult{}, oauth.ErrAccessDenied
	}
	target.Grant.User, target.Grant.Source = chosen.UserID, fields
	p := s.targetPhase(target, client, approveInteraction, request.OperationID, request.CommandID, s.intent("recover"), "")
	p.input.SelectedOriginalUser, p.input.SelectedOriginalSource = originalBindings.UserID, stored
	p.input.Binding.ActorID = identity.ActorID(originalBindings.UserID)
	p.input.Binding.SchemaID = identity.OAuthAccountSelectionContinuationOperation().SchemaID
	p.metadataRecovery = true
	return p, selected, nil
}

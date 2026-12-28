package oauthpostgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

// RecoveryRequest identifies one original command, never a new execution.
// OperationID is a selected canonical OAuth or own-consent mutation operation.
// Authorize requires the original current browser and tenant, with Token empty;
// continue additionally requires its original continuation. Token/revoke require
// the original client-bound protocol bearer and configured client authentication,
// with Session/TenantID empty. Browser operations accept no client credentials.
// Initial configured-workload token issuance has no incoming bearer: Token must
// be empty and the original command is authenticated against retained encrypted
// preparation using the owning client's Basic custody and trusted configuration.
// Workload exchange additionally requires its original source access token;
// encrypted preparation binds the original independent command and exact intent.
// No user, actor, scope, timestamp, redirect or command override is accepted.
// Session, Token and ClientAuthentication are borrowed secret custody; never
// log or serialize them.
type RecoveryRequest struct {
	OperationID string
	CommandID   identity.CommandID
	ClientID    string
	TenantID    identity.TenantID
	Session     auth.BearerCredential
	// AccountSelectionSession is the independently authenticated chosen cookie
	// for selection-continuation metadata only. It accepts no user ID or receipt.
	AccountSelectionSession auth.BearerCredential
	Token                   string
	ClientAuthentication    oauth.ClientAuthentication
	// ConsentID selects only the original consent-delete/update record. It must be
	// empty for other variants and conveys no authority without exact original
	// current browser, tenant/client and authenticated retained preparation.
	ConsentID string
	// APIKeyVerification is only the nonsecret exact handle disclosed by
	// APIKeyExchangeUnknownError. It selects initial key exchange with Token
	// empty; no caller-supplied owner is trusted before native reconciliation.
	APIKeyVerification *apikey.VerificationReconcileQuery
}

// Format redacts original bearer custody and correlated command scope.
func (RecoveryRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.RecoveryRequest(redacted)"))
}

// MarshalJSON denies implicit credential export.
func (RecoveryRequest) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// MarshalText denies implicit credential export.
func (RecoveryRequest) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// RecoveryResult contains only historical durability and bounded retry metadata.
// It contains no redirect, code, token, source identity or renewed permission.
// Unknown and live pending never prove rollback. Even committed recovery cannot
// redeliver an original credential or authorize another issuance.
type RecoveryResult struct {
	Outcome    identity.CommitOutcome
	CommandID  identity.CommandID
	RetryAfter time.Duration
}

// Format redacts correlated historical command metadata.
func (RecoveryResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.RecoveryResult(redacted)"))
}

// Recover authenticates original browser/grant custody and delegates solely to
// the existing coordinator's current-policy metadata reconciliation. It does
// not reserve, execute, generate, refresh admission or reveal retained output.
// Initial authorization authenticates its original encrypted preparation before
// disclosure because a random command ID alone does not prove client/session
// binding. Retain original keys/configuration and preparation history until
// recovery is retired. Missing/foreign custody denies; outages fail closed.
// Concurrent calls use independent native participants; earlier deadlines win.
func (s *Store) Recover(ctx context.Context, request RecoveryRequest) (out RecoveryResult, err error) {
	defer func() {
		if recover() != nil {
			out = RecoveryResult{Outcome: identity.CommitOutcomeUnknown, CommandID: request.CommandID}
			err = oauth.ErrUnavailable
		}
	}()
	ctx, stop, err := s.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	if _, err := identity.ParseCommandID(string(request.CommandID)); err != nil || len(request.ClientID) == 0 || len(request.ClientID) > 128 {
		return out, oauth.ErrInvalidRequest
	}
	if request.OperationID == "identity.oauth-server.end-session" {
		return s.recoverEndSession(ctx, request)
	}
	if request.OperationID == "identity.oauth-server.client-create" || request.OperationID == "identity.oauth-server.client-delete" || request.OperationID == "identity.oauth-server.client-rotate-secret" || request.OperationID == "identity.oauth-server.client-update" {
		return s.recoverClientManagement(ctx, request)
	}
	client, lookupErr := s.CurrentClient(ctx, request.ClientID)
	if lookupErr != nil {
		if !errors.Is(lookupErr, oauth.ErrInvalidClient) {
			return out, lookupErr
		}
		if request.ClientAuthentication.Method() != "none" {
			return out, oauth.ErrInvalidClient
		}
		return out, oauth.ErrAccessDenied
	}
	var p *phase
	var observed session.GetResult
	var selectedObserved session.GetResult
	var clientProof *clientAuthenticationSnapshot
	defer func() {
		if err == nil {
			if fence := s.finishClientAuthentication(ctx, client, clientProof); fence != nil {
				out = RecoveryResult{}
				err = fence
			}
		}
	}()
	authenticationContinuation := false
	if request.AccountSelectionSession.Token() != "" && request.OperationID != "identity.oauth-server.continue" {
		return out, oauth.ErrInvalidRequest
	}
	if request.OperationID != "identity.oauth-server.consent-delete" && request.OperationID != "identity.oauth-server.consent-update" && request.ConsentID != "" {
		return out, oauth.ErrInvalidRequest
	}
	if request.APIKeyVerification != nil && (request.OperationID != "identity.oauth-server.token" || !s.apiKeyExchangeSelected(client) || request.Token != "") {
		return out, oauth.ErrInvalidRequest
	}
	switch request.OperationID {
	case "identity.oauth-server.consent-update":
		if !s.config.ConsentNarrowing || client.Workload != nil || request.Token != "" || request.ClientAuthentication.Method() != "none" {
			return out, oauth.ErrAccessDenied
		}
		if _, err := identity.ParseSubjectID(request.ConsentID); err != nil {
			return out, oauth.ErrInvalidRequest
		}
		observed, err = s.recoverySession(ctx, request)
		if err != nil {
			return out, err
		}
		source, err := sessionpg.OriginalSessionFields(observed.Session)
		if err != nil {
			return out, oauth.ErrAccessDenied
		}
		p = s.consentNarrowPhase(client, observed, request.ConsentID, request.CommandID, source)
	case "identity.oauth-server.consent-delete":
		if !s.config.ConsentManagement || client.Workload != nil || request.Token != "" || request.ClientAuthentication.Method() != "none" {
			return out, oauth.ErrAccessDenied
		}
		if _, err := identity.ParseSubjectID(request.ConsentID); err != nil {
			return out, oauth.ErrInvalidRequest
		}
		observed, err = s.recoverySession(ctx, request)
		if err != nil {
			return out, err
		}
		source, err := sessionpg.OriginalSessionFields(observed.Session)
		if err != nil {
			return out, oauth.ErrAccessDenied
		}
		p = s.consentDeletePhase(client, observed, request.ConsentID, request.CommandID, source)
	case "identity.oauth-server.authorize", "identity.oauth-server.continue":
		if client.Workload != nil {
			return out, oauth.ErrAccessDenied
		}
		if request.ClientAuthentication.Method() != "none" {
			return out, oauth.ErrInvalidRequest
		}
		observed, err = s.recoverySession(ctx, request)
		if err != nil {
			return out, err
		}
		bindings, err := observed.Session.Bindings()
		if err != nil {
			return out, oauth.ErrAccessDenied
		}
		source, err := sessionpg.OriginalSessionFields(observed.Session)
		if err != nil {
			return out, oauth.ErrAccessDenied
		}
		if request.OperationID == "identity.oauth-server.authorize" {
			if request.Token != "" {
				return out, oauth.ErrInvalidRequest
			}
			p = &phase{store: s, client: client}
			p.input = phaseInput{Schema: 1, Configuration: s.identity, Transition: createInteraction, Grant: grantRecord{ID: string(request.CommandID), Tenant: bindings.TenantID, User: bindings.UserID, Source: source}, Intent: s.intent("authorize", string(request.CommandID))}
			p.bind(request.CommandID, request.OperationID, string(request.CommandID))
		} else {
			target, err := s.lookup(ctx, request.Token, client, []oauth.TokenKind{oauth.TokenContinuation})
			if err != nil {
				return out, publicError(ctx, err, oauth.ErrAccessDenied)
			}
			authenticationContinuation = authenticationRequested(target.Payload.Request)
			if target.Payload.Request.Prompt == "select_account" {
				p, selectedObserved, err = s.accountSelectionRecoveryPhase(ctx, request, client, target, observed)
				if err != nil {
					return out, err
				}
				break
			}
			if request.AccountSelectionSession.Token() != "" {
				return out, oauth.ErrInvalidRequest
			}
			if target.Grant.Tenant != bindings.TenantID || target.Grant.User != bindings.UserID || !authenticationContinuation && (request.CommandID != target.Transition || !sameJSON(source, target.Grant.Source)) {
				return out, oauth.ErrAccessDenied
			}
			if authenticationContinuation {
				// Before COMMIT the grant still points at the old source. Only
				// authenticated original preparation can establish which fresh
				// source attempted adoption; a current timestamp/subject cannot.
				// The same ciphertext authenticates an older attempt independently
				// of the current pointer after a checked reauthentication handoff.
				target.Grant.Source = source
			}
			p = s.targetPhase(target, client, approveInteraction, request.OperationID, request.CommandID, s.intent("recover"), "")
			p.metadataRecovery = authenticationContinuation
		}
	case "identity.oauth-server.token", "identity.oauth-server.revoke":
		clientProof, err = s.authenticateClientSnapshot(ctx, client, request.ClientAuthentication)
		if err != nil {
			return out, err
		}
		if request.TenantID != "" || request.Session.Token() != "" {
			return out, oauth.ErrInvalidRequest
		}
		if request.OperationID == "identity.oauth-server.token" && s.apiKeyExchangeSelected(client) && request.Token == "" {
			p, err = s.initialAPIKeyRecoveryPhase(ctx, client, request)
			if err != nil {
				return out, err
			}
			break
		}
		if request.OperationID == "identity.oauth-server.token" && client.Workload != nil && request.Token == "" {
			p = &phase{store: s, client: client, input: phaseInput{Schema: 1, Configuration: s.identity, Transition: createWorkload, Grant: grantRecord{ID: string(request.CommandID), Tenant: client.Workload.TenantID(), Source: []identity.FeatureField{}, Workload: &workloadSource{ID: client.Workload.ID(), Platform: client.Owner.PlatformID(), GlobalAuthorityID: s.config.WorkloadAuthority.GlobalAuthorityID, PolicyNamespace: s.config.WorkloadAuthority.PolicyNamespace}}, Intent: s.intent("client_credentials", string(request.CommandID))}}
			p.bind(request.CommandID, request.OperationID, string(request.CommandID))
			break
		}
		kinds := []oauth.TokenKind{oauth.TokenCode, oauth.TokenRefresh}
		if request.OperationID == "identity.oauth-server.token" && client.Workload != nil {
			if s.config.Protocol.WorkloadExchange == nil {
				return out, oauth.ErrInvalidRequest
			}
			kinds = []oauth.TokenKind{oauth.TokenAccess}
		}
		if request.OperationID == "identity.oauth-server.token" && s.humanExchangeSelected(client) {
			kinds = append(kinds, oauth.TokenAccess)
		}
		if request.OperationID == "identity.oauth-server.token" && s.apiKeyExchangeSelected(client) {
			kinds = []oauth.TokenKind{oauth.TokenAccess}
		}
		if request.OperationID == "identity.oauth-server.revoke" {
			kinds = []oauth.TokenKind{oauth.TokenAccess, oauth.TokenRefresh}
		}
		target, err := s.lookup(ctx, request.Token, client, kinds)
		if err != nil {
			return out, publicError(ctx, err, oauth.ErrAccessDenied)
		}
		transition := exchangeCode
		if request.OperationID == "identity.oauth-server.token" && client.Workload != nil {
			transition = exchangeWorkload
			now, err := s.introspectionTime(ctx)
			if err != nil {
				return out, err
			}
			if !activeIntrospectionArtifact(target, now) {
				return out, oauth.ErrAccessDenied
			}
			if _, err := s.workloadIntrospectionAuthority(ctx, target.Grant, client); err != nil {
				return out, publicError(ctx, err, oauth.ErrAccessDenied)
			}
			if err := s.readExchangeLineage(ctx, target, now); err != nil {
				return out, publicError(ctx, err, oauth.ErrAccessDenied)
			}
		}
		if request.OperationID == "identity.oauth-server.token" && target.Kind == oauth.TokenAccess && target.Grant.Workload == nil && target.Grant.APIKeySource == nil {
			if !s.humanExchangeSelected(client) {
				return out, oauth.ErrAccessDenied
			}
			transition = exchangeHumanCode
			now, err := s.introspectionTime(ctx)
			if err != nil {
				return out, err
			}
			if !activeIntrospectionArtifact(target, now) {
				return out, oauth.ErrAccessDenied
			}
			if _, err := s.introspectionAuthority(ctx, target.Grant, now); err != nil {
				return out, publicError(ctx, err, oauth.ErrAccessDenied)
			}
			if err := s.humanExchangeAuthority(ctx, target.Grant, client); err != nil {
				return out, publicError(ctx, err, oauth.ErrAccessDenied)
			}
			if err := s.readHumanExchangeLineage(ctx, target, client, now); err != nil {
				return out, publicError(ctx, err, oauth.ErrAccessDenied)
			}
		}
		if request.OperationID == "identity.oauth-server.token" && target.Grant.APIKeySource != nil {
			if !s.validAPIKeyGrant(target.Grant, client) {
				return out, oauth.ErrAccessDenied
			}
			transition = exchangeAPIKeyAccess
			if target.Grant.ID == string(request.CommandID) {
				p = &phase{store: s, client: client, input: phaseInput{Schema: 1, Configuration: s.identity, Transition: createAPIKeyGrant, Grant: target.Grant, Intent: s.intent("recover")}, metadataRecovery: true}
				p.bind(request.CommandID, request.OperationID, target.Grant.ID)
				break
			}
		}
		if request.OperationID == "identity.oauth-server.revoke" {
			if request.CommandID != target.Replay {
				return out, oauth.ErrAccessDenied
			}
			transition = revokeFamily
			if target.Kind == oauth.TokenAccess {
				transition = revokeAccess
			}
		} else if transition == exchangeWorkload || transition == exchangeHumanCode || transition == exchangeAPIKeyAccess {
			// The exact source/client binding and original intent are owned by
			// encrypted coordinator preparation, not a source-lifetime command.
		} else if request.CommandID == target.Replay {
			transition = rejectReplay
		} else if request.CommandID != target.Transition {
			return out, oauth.ErrAccessDenied
		}
		p = s.targetPhase(target, client, transition, request.OperationID, request.CommandID, s.intent("recover"), "")
		p.metadataRecovery = p.exchanging()
	default:
		return out, oauth.ErrInvalidRequest
	}
	if err := s.coordinator(p); err != nil {
		return out, err
	}
	if p.metadataRecovery && p.input.Transition == createAPIKeyGrant && p.input.Grant.APIKeySource != nil && p.input.Grant.APIKeySource.ConfigurationID == "" {
		admission, err := p.coordinator.ObserveCommandAdmission(ctx, p.query(), p.caller())
		if err != nil {
			return out, publicError(ctx, err, oauth.ErrAccessDenied)
		}
		if admission.Validate() != nil {
			return out, oauth.ErrUnavailable
		}
		if admission.Absent {
			// Verification may have committed without OAuth ever being submitted.
			// Only the sole coordinator can prove that original absence; no local
			// result is manufactured from a source outcome or an elapsed deadline.
			result, err := p.coordinator.RecoverFeatureCommand(ctx, p.query(), p.caller())
			return RecoveryResult{Outcome: result.Outcome, CommandID: request.CommandID, RetryAfter: result.RetryAfter}, publicError(ctx, err, oauth.ErrAccessDenied)
		}
	}
	if p.input.Transition == narrowConsent {
		binding, wire, err := p.coordinator.QueryRequestPreparation(ctx, p.query(), p.caller(), p.registration(), p)
		if err != nil {
			return out, publicError(ctx, err, oauth.ErrAccessDenied)
		}
		defer clear(wire)
		if err := p.restoreNarrowingRequest(ctx, binding, wire); err != nil {
			return out, publicError(ctx, err, oauth.ErrAccessDenied)
		}
	}
	if request.OperationID == "identity.oauth-server.authorize" || p.input.Transition == createWorkload || p.exchanging() || p.input.Transition == deleteConsent || p.input.Transition == narrowConsent || authenticationContinuation {
		wire, generation, err := p.coordinator.QueryFeaturePreparation(ctx, p.query(), p.caller(), p.registration(), p)
		if err != nil {
			return out, publicError(ctx, err, oauth.ErrAccessDenied)
		}
		defer clear(wire)
		if err := p.restore(ctx, generation, wire, true); err != nil {
			return out, publicError(ctx, err, oauth.ErrAccessDenied)
		}
		if p.input.Transition == deleteConsent && (p.input.Deletion == nil || p.input.Deletion.ID != request.ConsentID || p.input.Binding.RecordID != request.ConsentID) {
			return out, oauth.ErrAccessDenied
		}
		if p.input.Transition == narrowConsent && (p.input.Narrowing == nil || p.input.Narrowing.ID != request.ConsentID || p.input.Binding.RecordID != request.ConsentID) {
			return out, oauth.ErrAccessDenied
		}
		// Authentication of retained context is not a credential delivery path.
		p.output = preparedOutput{}
	}
	if request.Session.Token() != "" && observed.ValidateAt(s.now()) != nil {
		return out, oauth.ErrAccessDenied
	}
	if selectedObserved.Authenticated && selectedObserved.ValidateAt(s.now()) != nil {
		return out, oauth.ErrAccessDenied
	}
	result, err := p.coordinator.RecoverFeatureCommand(ctx, p.query(), p.caller())
	out = RecoveryResult{Outcome: result.Outcome, CommandID: request.CommandID, RetryAfter: result.RetryAfter}
	return out, publicError(ctx, err, oauth.ErrAccessDenied)
}

// mfaBrowserSession reads a browser that may hold a completed password/MFA
// session: RP-initiated end-session (logout only reduces access) and managed
// client registration, reads and changes (whose Work fences the factor).
// Beside a single-factor password session it authenticates every completed
// password/MFA session; each caller still binds the exact original session
// and refuses the profiles it does not admit. Other store reads keep
// recoverySession's single-factor reader.
func (s *Store) mfaBrowserSession(ctx context.Context, request RecoveryRequest) (session.GetResult, error) {
	profile := s.config.Session.Profile
	reader, err := sessionpg.NewSelectedSessionService(s.pool, sessionpg.SelectedSessionServiceConfig{
		Repository: s.config.Session.Repository, Validation: s.config.Session.Validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{Verified: &profile}, MFAPassword: &profile},
	})
	if err != nil {
		return session.GetResult{}, oauth.ErrUnavailable
	}
	return s.readBrowserSession(ctx, reader, request)
}

func (s *Store) recoverySession(ctx context.Context, request RecoveryRequest) (session.GetResult, error) {
	reader, err := sessionpg.NewSessionService(s.pool, s.config.Session)
	if err != nil {
		return session.GetResult{}, oauth.ErrUnavailable
	}
	return s.readBrowserSession(ctx, reader, request)
}

func (s *Store) readBrowserSession(ctx context.Context, reader *session.SessionService, request RecoveryRequest) (session.GetResult, error) {
	if len(request.TenantID) == 0 || len(request.TenantID) > 128 {
		return session.GetResult{}, oauth.ErrInvalidRequest
	}
	token, err := session.ParseToken(request.Session.Token())
	if err != nil {
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	observed, err := reader.Get(ctx, session.GetRequest{TenantID: request.TenantID, Credential: credential})
	if err != nil {
		return session.GetResult{}, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if !observed.Authenticated || observed.ValidateAt(s.now()) != nil {
		return session.GetResult{}, oauth.ErrAccessDenied
	}
	return observed, nil
}

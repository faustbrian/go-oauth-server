package oauthpostgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

func (p *phase) mutate(ctx context.Context, w kernel.Work) error {
	if p.input.Transition == issueSessionAccess {
		if p.sessionAccess == nil || p.output.SessionAccess == nil {
			return identity.ForbiddenError{}
		}
		if err := p.store.insertSessionAccessGrant(ctx, w, p.input.Grant, *p.output.SessionAccess); err != nil {
			return err
		}
		return p.recordGrantEffect(ctx, w)
	}
	if p.input.Device != nil {
		return p.mutateDevice(ctx, w)
	}
	return p.mutateOAuth(ctx, w)
}

func (p *phase) mutateOAuth(ctx context.Context, w kernel.Work) error {
	if p.input.Transition == endSession {
		return p.mutateEndSession(ctx, w)
	}
	if p.input.ClientChange != nil {
		return p.mutateClientChange(ctx, w)
	}
	if p.input.Transition == deleteConsent {
		return p.mutateConsentDeletion(ctx, w)
	}
	if p.input.Transition == narrowConsent {
		return p.mutateConsentNarrowing(ctx, w)
	}
	i := p.input
	g := i.Grant
	s := p.store.schema
	source, err := json.Marshal(g.Source)
	if err != nil {
		return identity.UnavailableError{}
	}
	defer clear(source)
	scopes, err := json.Marshal(i.Scopes)
	if err != nil {
		return identity.UnavailableError{}
	}
	defer clear(scopes)
	if i.Transition == createInteraction {
		// Work deliberately fixes bytes to bytea, not a driver-selected JSON
		// codec. Bounded nonsecret projections use text with explicit jsonb casts.
		columns, values := "", ""
		args := []any{g.ID, string(g.Tenant), string(g.User), g.ClientID, strconv.FormatUint(g.ClientVersion, 10), g.ClientFingerprint[:], string(source), string(scopes), g.Resource, g.CreatedAt, g.ExpiresAt}
		if i.SilentConsent != nil {
			columns, values = ",consent_id,consent_generation", ",$12,$13::numeric"
			args = append(args, g.ConsentID, strconv.FormatUint(g.ConsentGeneration, 10))
		}
		n, err := w.Exec(ctx, `INSERT INTO `+s+`.grants(grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version`+columns+`) VALUES($1,$2,$3,$4,$5::numeric,$6,$7::jsonb,$8::jsonb,$9,'active',$10,$11,1`+values+`)`, args...)
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
		if err := p.bindSubject(ctx, w); err != nil {
			return err
		}
	} else if i.Transition == createAPIKeyGrant {
		keySource, err := json.Marshal(g.APIKeySource)
		if err != nil {
			return identity.UnavailableError{}
		}
		defer clear(keySource)
		var user any = string(g.User)
		if p.store.organizationAPIKeyID != "" {
			user = nil
		}
		n, err := w.Exec(ctx, `INSERT INTO `+s+`.grants(grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version,api_key_source,api_key_only) VALUES($1,$2,$3,$4,$5::numeric,$6,'[]'::jsonb,$7::jsonb,$8,'active',$9,$10,1,$11::jsonb,true)`, g.ID, string(g.Tenant), user, g.ClientID, strconv.FormatUint(g.ClientVersion, 10), g.ClientFingerprint[:], string(scopes), g.Resource, g.CreatedAt, g.ExpiresAt, string(keySource))
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
	} else if i.Transition == createWorkload {
		workload, err := json.Marshal(g.Workload)
		if err != nil {
			return identity.UnavailableError{}
		}
		defer clear(workload)
		n, err := w.Exec(ctx, `INSERT INTO `+s+`.grants(grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version,workload_source) VALUES($1,$2,NULL,$3,$4::numeric,$5,'[]'::jsonb,$6::jsonb,$7,'active',$8,$9,1,$10::jsonb)`, g.ID, string(g.Tenant), g.ClientID, strconv.FormatUint(g.ClientVersion, 10), g.ClientFingerprint[:], string(scopes), g.Resource, g.CreatedAt, g.ExpiresAt, string(workload))
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
	} else if i.Transition != revokeAccess && !p.exchanging() {
		state := "active"
		if i.Transition == denyInteraction || i.Transition == rejectReplay || i.Transition == revokeFamily {
			state = "revoked"
		}
		grantScopes := scopes
		if i.Transition != approveInteraction {
			grantScopes, err = json.Marshal(g.Scopes)
			if err != nil {
				return identity.UnavailableError{}
			}
			defer clear(grantScopes)
		}
		var n int64
		var err error
		if i.SelectedOriginalUser != "" {
			consent := ""
			if p.store.config.ConsentManagement {
				consent = " AND consent_id IS NULL"
			}
			n, err = w.Exec(ctx, `UPDATE `+s+`.grants SET state=$3,scopes=$4::jsonb,source_session=$5::jsonb,user_id=$6,version=version+1 WHERE grant_id=$1 AND version=$2::numeric AND state='active' AND user_id=$7`+consent, g.ID, strconv.FormatUint(g.Version, 10), state, string(grantScopes), string(source), string(g.User), string(i.SelectedOriginalUser))
		} else if i.PreviousSource != nil {
			n, err = w.Exec(ctx, `UPDATE `+s+`.grants SET state=$3,scopes=$4::jsonb,source_session=$5::jsonb,version=version+1 WHERE grant_id=$1 AND version=$2::numeric AND state='active'`, g.ID, strconv.FormatUint(g.Version, 10), state, string(grantScopes), string(source))
		} else {
			n, err = w.Exec(ctx, `UPDATE `+s+`.grants SET state=$3,scopes=$4::jsonb,version=version+1 WHERE grant_id=$1 AND version=$2::numeric AND state='active'`, g.ID, strconv.FormatUint(g.Version, 10), state, string(grantScopes))
		}
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
	}
	if i.Device == nil && (i.Transition == approveInteraction || i.Transition == denyInteraction || i.Transition == exchangeCode || i.Transition == rotateRefresh) {
		n, err := w.Exec(ctx, `UPDATE `+s+`.artifacts SET state='consumed',consumed_by=$4 WHERE digest_version=$1 AND digest=$2 AND kind=$3 AND state='active'`, i.Target.KeyVersion, i.Target.Sum[:], int16(i.TargetKind), string(i.Binding.CommandID))
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
	}
	if i.Transition == denyInteraction || i.Transition == rejectReplay || i.Transition == revokeFamily {
		if _, err := w.Exec(ctx, `UPDATE `+s+`.artifacts SET state='revoked' WHERE grant_id=$1 AND state='active'`, g.ID); err != nil {
			return err
		}
	}
	if i.Transition == revokeAccess {
		n, err := w.Exec(ctx, `UPDATE `+s+`.artifacts SET state='revoked' WHERE digest_version=$1 AND digest=$2 AND kind=$3 AND state='active'`, i.Target.KeyVersion, i.Target.Sum[:], int16(oauth.TokenAccess))
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
	}
	if i.Transition == approveInteraction {
		if p.selectedPairwiseBinding() {
			if err := p.bindSubject(ctx, w); err != nil {
				return err
			}
		}
		// An independent consent row is never inferred from the grant's version.
		// The frozen absence/ID/version is fenced in this same Work before and
		// after mutation; another grant cannot silently replace its identity.
		var n int64
		var err error
		if p.store.config.ConsentManagement {
			fp := clientFingerprint(p.client)
			columns, insert, update := "", "", ""
			var expiry any
			if p.store.config.ConsentReuseTTL != 0 || i.Consent.ExpiresAt != nil {
				// Approval time and its captured exclusive expiry change in ONE
				// statement: an expired row must not fail the invariant between
				// setting granted_at and a later expiry write. Legacy restored
				// preparation has nil expiry and cannot invent reuse authority.
				columns, insert, update = ",expires_at", ",$9", ",expires_at=$11"
				if i.Consent.ExpiresAt != nil {
					expiry = *i.Consent.ExpiresAt
				}
			}
			if i.Consent.Created {
				args := []any{string(g.Tenant), string(g.User), g.ClientID, strconv.FormatUint(g.ClientVersion, 10), string(scopes), i.CreatedAt, i.Consent.ID, fp[:]}
				if columns != "" {
					args = append(args, expiry)
				}
				n, err = w.Exec(ctx, `INSERT INTO `+s+`.consents(consent_id,tenant_id,user_id,client_id,client_version,scopes,granted_at,version,client_fingerprint`+columns+`) VALUES($7,$1,$2,$3,$4::numeric,$5::jsonb,$6,1,$8`+insert+`)`, args...)
			} else {
				args := []any{string(g.Tenant), string(g.User), g.ClientID, strconv.FormatUint(g.ClientVersion, 10), string(scopes), i.CreatedAt, i.Consent.ID, strconv.FormatUint(i.Consent.BeforeVersion, 10), strconv.FormatUint(i.Consent.AfterVersion, 10), fp[:]}
				if columns != "" {
					args = append(args, expiry)
				}
				n, err = w.Exec(ctx, `UPDATE `+s+`.consents SET client_version=$4::numeric,scopes=$5::jsonb,granted_at=$6,version=$9::numeric,client_fingerprint=$10`+update+` WHERE tenant_id=$1 AND user_id=$2 AND client_id=$3 AND consent_id=$7 AND version=$8::numeric`, args...)
			}
		} else if i.Consent.Created {
			n, err = w.Exec(ctx, `INSERT INTO `+s+`.consents(consent_id,tenant_id,user_id,client_id,client_version,scopes,granted_at,version) VALUES($7,$1,$2,$3,$4::numeric,$5::jsonb,$6,1)`, string(g.Tenant), string(g.User), g.ClientID, strconv.FormatUint(g.ClientVersion, 10), string(scopes), i.CreatedAt, i.Consent.ID)
		} else {
			n, err = w.Exec(ctx, `UPDATE `+s+`.consents SET client_version=$4::numeric,scopes=$5::jsonb,granted_at=$6,version=$9::numeric WHERE tenant_id=$1 AND user_id=$2 AND client_id=$3 AND consent_id=$7 AND version=$8::numeric`, string(g.Tenant), string(g.User), g.ClientID, strconv.FormatUint(g.ClientVersion, 10), string(scopes), i.CreatedAt, i.Consent.ID, strconv.FormatUint(i.Consent.BeforeVersion, 10), strconv.FormatUint(i.Consent.AfterVersion, 10))
		}
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
		if p.store.config.ConsentManagement {
			if err := p.bindApprovedConsent(ctx, w); err != nil {
				return err
			}
		}
		if err := w.RecordOAuthConsent(p, kernel.OAuthConsentMutation{ID: i.Consent.ID, BeforeVersion: i.Consent.BeforeVersion, AfterVersion: i.Consent.AfterVersion, Created: i.Consent.Created}); err != nil {
			return err
		}
	}
	selection := ""
	if i.Transition == createInteraction {
		selection = i.AccountSelection
	}
	payload, err := json.Marshal(artifactPayload{Schema: 1, Request: i.Request, Scopes: i.Scopes, Subject: p.output.Subject, SigningKeyID: p.output.SigningKeyID, Exchange: i.Exchange, HumanExchange: i.HumanExchange, HumanRefresh: i.HumanRefresh, APIKeyExchange: i.APIKeyExchange, AccountSelection: selection})
	if err != nil {
		return identity.UnavailableError{}
	}
	defer clear(payload)
	var parent any
	if i.TargetID != "" {
		parent = i.TargetID
	}
	for _, artifact := range p.output.Artifacts {
		columns, values := "", ""
		args := []any{artifact.Digest.KeyVersion, artifact.Digest.Sum[:], int16(artifact.Kind), g.ClientID, g.ID, i.CreatedAt, artifact.ExpiresAt, string(artifact.Transition), string(artifact.Replay), string(payload), artifact.ID, parent, string(i.Binding.CommandID)}
		if workloadProfileSelected(p.store.config.Protocol) {
			columns = ",workload_only"
			values = ",$14"
			args = append(args, g.Workload != nil)
		}
		if i.Transition == exchangeWorkload {
			columns += ",workload_exchange"
			values += ",$" + strconv.Itoa(len(args)+1)
			args = append(args, true)
		}
		if i.Transition == exchangeHumanCode {
			columns += ",human_code_exchange"
			values += ",$" + strconv.Itoa(len(args)+1)
			args = append(args, true)
		}
		if g.APIKeySource != nil {
			columns += ",api_key_only,api_key_root"
			values += ",$" + strconv.Itoa(len(args)+1) + ",$" + strconv.Itoa(len(args)+2)
			args = append(args, true, i.Transition == createAPIKeyGrant)
		}
		if i.SilentConsent != nil {
			// A silent code is a genuine grant root, not a fabricated consumed
			// interaction. Forward history permits exactly this marked code kind;
			// ordinary access/refresh and workload parent rules remain unchanged.
			columns += ",silent_code"
			values += ",$" + strconv.Itoa(len(args)+1)
			args = append(args, true)
		}
		if i.Device != nil && i.Device.Condition == oauth.DeviceSucceeded {
			columns += ",device_root"
			values += ",$" + strconv.Itoa(len(args)+1)
			args = append(args, true)
		}
		n, err := w.Exec(ctx, `INSERT INTO `+s+`.artifacts(artifact_id,digest_version,digest,kind,client_id,grant_id,created_at,expires_at,state,transition_command,replay_command,payload,parent_artifact_id,issued_by`+columns+`) VALUES($11,$1,$2,$3,$4,$5,$6,$7,'active',$8,$9,$10::jsonb,$12::text,$13`+values+`)`, args...)
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
		if err := p.insertUserInfoBearerLocator(ctx, w, artifact); err != nil {
			return err
		}
	}
	if err := p.persistIssuedHint(ctx, w); err != nil {
		return err
	}
	return p.recordGrantEffect(ctx, w)
}

func (p *phase) recordGrantEffect(ctx context.Context, w kernel.Work) error {
	binding := p.input.Binding
	life := p.lifecycle()
	digest := effectDigest(binding, p.registration(), life)
	n, err := w.Exec(ctx, `INSERT INTO `+p.store.schema+`.effects(tenant_id,command_id,operation_id,record_id,grant_id,before_version,after_version,binding_digest) VALUES($1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8)`,
		string(binding.TenantID), string(binding.CommandID), binding.OperationID, binding.RecordID, p.input.Grant.ID,
		strconv.FormatUint(life.BeforeVersion, 10), strconv.FormatUint(life.AfterVersion, 10), digest[:])
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func effectDigest(b identity.CommandBinding, f kernel.FeatureRegistration, l kernel.LifecyclePlan) [32]byte {
	wire, _ := json.Marshal(struct {
		Profile   string
		Binding   identity.CommandBinding
		Feature   kernel.FeatureRegistration
		Lifecycle kernel.LifecyclePlan
	}{"oauth-participant-effect-v1", b, f, l})
	defer clear(wire)
	return sha256.Sum256(wire)
}

// RecoverParticipant observes immutable participant evidence for the original
// command transition. Today's grant/artifact state never manufactures a receipt;
// the sole coordinator separately reconciles its journal, audit and lifecycle.
func (p *phase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p.sessionProof != nil {
		b, f, life, err := w.FeatureScope(p)
		if err != nil || b != p.input.Binding || f != p.registration() || life != p.lifecycle() {
			return kernel.RecoveryUnknown, identity.ForbiddenError{}
		}
		// This feature only stages the capability. Its issuer, counters, audit
		// and lifecycle each prove their actual durable effect separately.
		return kernel.RecoveryNotCommitted, nil
	}
	if deviceOperationName(p.input.Binding.OperationID) {
		return p.recoverDeviceParticipant(ctx, w)
	}
	return p.recoverOAuthParticipant(ctx, w)
}

func (p *phase) recoverOAuthParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, life, err := w.FeatureScope(p)
	if err != nil || f.Contributor != p.Descriptor() || f.Operation != p.operation(b.OperationID) || !oauthLifecycle(life.EventType) || life.AfterVersion != life.BeforeVersion+1 {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if b.OperationID == "identity.oauth-server.end-session" {
		if p.input.Logout == nil || p.input.Binding != b {
			return kernel.RecoveryUnknown, identity.ForbiddenError{}
		}
		original, err := sessionpg.OriginalSessionFromFields(p.input.Grant.Tenant, p.input.Grant.User, p.input.Grant.Source)
		if err != nil {
			return kernel.RecoveryUnknown, err
		}
		status, err := p.store.endSession.Recover(ctx, w, p, original)
		if err != nil || status != kernel.RecoveryCommitted {
			return status, err
		}
	}
	ownerColumn := "grant_id"
	if b.OperationID == dynamicRegistrationOperation || b.OperationID == "identity.oauth-server.client-create" || b.OperationID == "identity.oauth-server.client-delete" || b.OperationID == "identity.oauth-server.client-rotate-secret" || b.OperationID == "identity.oauth-server.client-update" {
		ownerColumn = "client_id"
	}
	if b.OperationID == "identity.oauth-server.consent-delete" || b.OperationID == "identity.oauth-server.consent-update" {
		ownerColumn = "consent_id"
	}
	rows, err := w.Query(ctx, `SELECT `+ownerColumn+`,before_version::text,after_version::text,binding_digest FROM `+p.store.schema+`.effects WHERE tenant_id=$1 AND command_id=$2 AND operation_id=$3 AND record_id=$4`, string(b.TenantID), string(b.CommandID), b.OperationID, b.RecordID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return kernel.RecoveryUnknown, rows.Err()
		}
		return kernel.RecoveryNotCommitted, nil
	}
	var grant, before, after string
	var digest []byte
	if rows.Scan(&grant, &before, &after, &digest) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	want := effectDigest(b, f, life)
	if before != strconv.FormatUint(life.BeforeVersion, 10) || after != strconv.FormatUint(life.AfterVersion, 10) || subtle.ConstantTimeCompare(digest, want[:]) != 1 || grant == "" {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if (b.OperationID == "identity.oauth-server.consent-delete" || b.OperationID == "identity.oauth-server.consent-update") && grant != b.RecordID {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if (b.OperationID == dynamicRegistrationOperation || b.OperationID == "identity.oauth-server.client-create" || b.OperationID == "identity.oauth-server.client-delete" || b.OperationID == "identity.oauth-server.client-rotate-secret" || b.OperationID == "identity.oauth-server.client-update") && grant != oauth.ManagedClientPrefix+b.RecordID {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}

func oauthLifecycle(event string) bool {
	switch event {
	case "session.revoked.v1", "grant.created.v1", "grant.authorized.v1", "grant.scope_changed.v1", "grant.code_exchanged.v1", "grant.refresh_rotated.v1", "grant.revoked.v1", "oauth_access.revoked.v1", "oauth_access.exchanged.v1", "consent.revoked.v1", "consent.scope_changed.v1", "oauth_client.created.v1", "oauth_client.revoked.v1", "oauth_client.secret_rotated.v1", "oauth_client.configuration_changed.v1":
		return true
	default:
		return false
	}
}

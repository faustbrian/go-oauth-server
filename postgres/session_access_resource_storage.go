package oauthpostgres

import (
	"context"
	"crypto/hmac"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

// sessionAccessStoredGrant retains the issuer's original source projection.
// Reading current consent does not replace that source or renew its lifetime.
type sessionAccessStoredGrant struct {
	Grant           grantRecord
	Issuance        sessionAccessIssuance
	ConsentVersion  uint64
	ConsentDeadline time.Time
}

func (sessionAccessStoredGrant) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthpostgres.sessionAccessStoredGrant(redacted)"))
}

// readSessionAccessGrant is called only after signature and claim validation.
// It uses the existing primary store, not an artifact scan or another authority
// store. The caller owns current-time, original-session and exact-JWT checks.
func (s *Store) readSessionAccessGrant(ctx context.Context, tenant identity.TenantID, grantID string) (sessionAccessStoredGrant, error) {
	if ctx == nil || s == nil || s.pool == nil || s.pool.Raw() == nil {
		return sessionAccessStoredGrant{}, oauth.ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return sessionAccessStoredGrant{}, err
	}
	if !boundedText(string(tenant), 128) {
		return sessionAccessStoredGrant{}, oauth.ErrInvalidResourceToken
	}
	if _, err := identity.ParseSubjectID(grantID); err != nil {
		return sessionAccessStoredGrant{}, oauth.ErrInvalidResourceToken
	}

	// Legacy zero-TTL composition has no consent expiry column. Never mention
	// that column unless the existing consent-reuse profile selects its history.
	approvalColumns := `NULL::timestamptz,NULL::timestamptz`
	if s.config.ConsentReuseTTL > 0 {
		approvalColumns = `c.granted_at,c.expires_at`
	}
	workloadColumn := `NULL::jsonb`
	if workloadProfileSelected(s.config.Protocol) {
		workloadColumn = `g.workload_source`
	}
	apiKeyColumn := `NULL::jsonb`
	if s.config.Protocol.APIKeyExchange != nil {
		apiKeyColumn = `g.api_key_source`
	}

	// Each join targets an existing unique owner: grant, issuance, owned
	// consent and kid. LIMIT 2 additionally rejects an unexpected second row.
	rows, err := s.pool.Raw().Query(ctx, `SELECT
 g.grant_id,g.tenant_id,COALESCE(g.user_id,''),g.client_id,g.client_version::text,
 g.client_fingerprint,g.source_session,g.scopes,g.resource,g.created_at,g.expires_at,
 g.version::text,g.state,g.consent_id,g.consent_generation::text,`+workloadColumn+`,`+apiKeyColumn+`,
 i.digest_version,i.digest,i.kid,
 c.version::text,c.generation::text,c.state,c.client_version::text,c.client_fingerprint,c.scopes,
 k.state,k.published_at IS NOT NULL,k.last_expiry>=g.expires_at,`+approvalColumns+`
 FROM `+s.schema+`.grants g
 JOIN `+s.schema+`.session_access_issuances i ON i.grant_id=g.grant_id
 JOIN `+s.schema+`.consents c ON c.consent_id=g.consent_id
  AND c.tenant_id=g.tenant_id AND c.user_id=g.user_id AND c.client_id=g.client_id
 JOIN `+s.schema+`.signing_keys k ON k.kid=i.kid
 WHERE g.grant_id=$1 AND g.tenant_id=$2
 LIMIT 2`, grantID, string(tenant))
	if err != nil {
		return sessionAccessStoredGrant{}, publicError(ctx, err, oauth.ErrInvalidResourceToken)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return sessionAccessStoredGrant{}, publicError(ctx, err, oauth.ErrInvalidResourceToken)
		}
		return sessionAccessStoredGrant{}, oauth.ErrInvalidResourceToken
	}

	var stored sessionAccessStoredGrant
	g := &stored.Grant
	var clientVersion, grantVersion, grantGeneration, consentVersion, consentGeneration, consentClientVersion string
	var grantState, consentState, keyState string
	var fingerprint, source, scopeWire, workloadWire, apiKeyWire, digest, consentFingerprint, consentScopeWire []byte
	var digestVersion int64
	var published, signingExpiryCovered bool
	var grantedAt, consentExpiry *time.Time
	err = rows.Scan(
		&g.ID, &g.Tenant, &g.User, &g.ClientID, &clientVersion,
		&fingerprint, &source, &scopeWire, &g.Resource, &g.CreatedAt, &g.ExpiresAt,
		&grantVersion, &grantState, &g.ConsentID, &grantGeneration, &workloadWire, &apiKeyWire,
		&digestVersion, &digest, &stored.Issuance.Kid,
		&consentVersion, &consentGeneration, &consentState, &consentClientVersion, &consentFingerprint, &consentScopeWire,
		&keyState, &published, &signingExpiryCovered, &grantedAt, &consentExpiry)
	if err != nil {
		return sessionAccessStoredGrant{}, publicError(ctx, err, oauth.ErrInvalidResourceToken)
	}
	if rows.Next() {
		return sessionAccessStoredGrant{}, oauth.ErrUnavailable
	}
	if err := rows.Err(); err != nil {
		return sessionAccessStoredGrant{}, publicError(ctx, err, oauth.ErrInvalidResourceToken)
	}
	rows.Close()

	var consentScopes []string
	if len(fingerprint) != 32 || len(consentFingerprint) != 32 || len(digest) != 32 ||
		digestVersion < 1 || digestVersion > 1<<32-1 || !boundedText(stored.Issuance.Kid, 128) ||
		decodeJSON(source, &g.Source) != nil || len(g.Source) == 0 ||
		decodeJSON(scopeWire, &g.Scopes) != nil || decodeJSON(consentScopeWire, &consentScopes) != nil {
		return sessionAccessStoredGrant{}, oauth.ErrUnavailable
	}
	if _, err := selectedScopes(g.Scopes); err != nil {
		return sessionAccessStoredGrant{}, oauth.ErrUnavailable
	}
	if _, err := selectedScopes(consentScopes); err != nil {
		return sessionAccessStoredGrant{}, oauth.ErrUnavailable
	}
	copy(g.ClientFingerprint[:], fingerprint)
	copy(stored.Issuance.Digest.Sum[:], digest)
	stored.Issuance.Digest.KeyVersion = uint32(digestVersion)
	if stored.Issuance.Digest.Sum == ([32]byte{}) {
		return sessionAccessStoredGrant{}, oauth.ErrUnavailable
	}
	if len(workloadWire) > 0 {
		var original workloadSource
		if decodeJSON(workloadWire, &original) != nil {
			return sessionAccessStoredGrant{}, oauth.ErrUnavailable
		}
		g.Workload = &original
	}
	if len(apiKeyWire) > 0 {
		var original apiKeyGrantSource
		if decodeJSON(apiKeyWire, &original) != nil {
			return sessionAccessStoredGrant{}, oauth.ErrUnavailable
		}
		g.APIKeySource = &original
	}

	// Versions are numeric uint64 domains in the installed history. Preserve
	// the stored grant version; accepting a fabricated version 1 would hide a
	// grant lifecycle transition from the caller's exact signed-claim comparison.
	versions := []struct {
		wire   string
		target *uint64
	}{
		{clientVersion, &g.ClientVersion}, {grantVersion, &g.Version},
		{grantGeneration, &g.ConsentGeneration}, {consentVersion, &stored.ConsentVersion},
	}
	for _, version := range versions {
		parsed, err := strconv.ParseUint(version.wire, 10, 64)
		if err != nil || parsed == 0 {
			return sessionAccessStoredGrant{}, oauth.ErrUnavailable
		}
		*version.target = parsed
	}
	currentGeneration, generationErr := strconv.ParseUint(consentGeneration, 10, 64)
	currentClientVersion, clientErr := strconv.ParseUint(consentClientVersion, 10, 64)
	if generationErr != nil || clientErr != nil || currentGeneration == 0 || currentClientVersion == 0 {
		return sessionAccessStoredGrant{}, oauth.ErrUnavailable
	}
	if _, err := identity.ParseSubjectID(g.ConsentID); err != nil {
		return sessionAccessStoredGrant{}, oauth.ErrUnavailable
	}
	if grantState != "active" && grantState != "revoked" ||
		consentState != "active" && consentState != "revoked" ||
		keyState != "registered" && keyState != "published" && keyState != "retired" && keyState != "compromised" {
		return sessionAccessStoredGrant{}, oauth.ErrUnavailable
	}
	if grantState != "active" || consentState != "active" ||
		currentGeneration != g.ConsentGeneration || currentClientVersion != g.ClientVersion ||
		!hmac.Equal(consentFingerprint, g.ClientFingerprint[:]) || !scopeSubset(g.Scopes, consentScopes) ||
		!published || !signingExpiryCovered || keyState != "published" && keyState != "retired" {
		return sessionAccessStoredGrant{}, oauth.ErrInvalidResourceToken
	}
	if s.config.ConsentReuseTTL > 0 {
		if grantedAt == nil || consentExpiry == nil || grantedAt.IsZero() ||
			grantedAt.After(g.CreatedAt) ||
			!consentExpiry.After(*grantedAt) || consentExpiry.After(grantedAt.Add(s.config.ConsentReuseTTL)) {
			return sessionAccessStoredGrant{}, oauth.ErrInvalidResourceToken
		}
		stored.ConsentDeadline = *consentExpiry
	}
	if err := ctx.Err(); err != nil {
		return sessionAccessStoredGrant{}, err
	}
	return stored, nil
}

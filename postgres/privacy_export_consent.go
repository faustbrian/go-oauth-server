package oauthpostgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

const privacyConsentExportOwner = "oauth-server"

// ConsentPrivacyExportConfig selects the native consent schema with the real
// ConsentExpiryMigrationSource installed. MaximumDuration must be positive and
// at most one minute. Every writer retaining consent for the selected subject
// must use lifecycle tracking; this does not qualify previously untracked history.
type ConsentPrivacyExportConfig struct {
	Schema          string
	MaximumDuration time.Duration
}

// ConsentPrivacyExportContributor stages retained active and revoked consents
// at the original tracked subject cut. It borrows Work serially, owns no pool,
// connection, transaction or goroutine, and is safe for concurrent independent
// invocations. It grants no request, worker or download authority. Base-only
// schemas lacking actual nullable expiry fail closed; no fallback is attempted.
type ConsentPrivacyExportContributor struct {
	schema          string
	maximumDuration time.Duration
}

var _ kernel.PrivacyExportStagedContributor = (*ConsentPrivacyExportContributor)(nil)

// NewConsentPrivacyExportContributor validates and quotes one native schema
// without IO. The caller must install expiry history and select a fully tracked
// native writer cohort before enabling capture. Direct SQL or untracked writers
// invalidate the complete-subject cut, even if the request itself tracks changes.
func NewConsentPrivacyExportContributor(config ConsentPrivacyExportConfig) (*ConsentPrivacyExportContributor, error) {
	if !validSchema(config.Schema) || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute {
		return nil, identity.InvalidInputError{Field: "oauth_consent_privacy_export"}
	}
	return &ConsentPrivacyExportContributor{schema: pgx.Identifier{config.Schema}.Sanitize(), maximumDuration: config.MaximumDuration}, nil
}

// Descriptor identifies the fixed V1 OAuth consent projection. Nil and zero
// contributors are invalid and cannot be registered.
func (p *ConsentPrivacyExportContributor) Descriptor() kernel.ContributorDescriptor {
	if p == nil || p.schema == "" || p.maximumDuration <= 0 || p.maximumDuration > time.Minute {
		return kernel.ContributorDescriptor{}
	}
	return kernel.ContributorDescriptor{Owner: privacyConsentExportOwner, ContractID: privacyConsentExportOwner + "/privacy-cut-v1", Version: 1}
}

// CapturePrivacyExportCut reads the positive lifecycle frontier from the
// original subject-locked, tracking-enabled Work, not a current-state clock.
func (p *ConsentPrivacyExportContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
	if p.Descriptor().Owner == "" || ctx == nil {
		return 0, identity.InvalidInputError{Field: "oauth_consent_privacy_export"}
	}
	bounded, cancel := context.WithTimeout(ctx, p.maximumDuration)
	defer cancel()
	return w.ReadTrackedLifecyclePosition(bounded, p)
}

// CapturePrivacyExportFragment stages only consent ID, client ID, canonical
// scopes, latest explicit approval time and actual optional expiry. Retained
// revoked/expired rows are included. Exact absence is not-applicable; malformed,
// oversized, unavailable or changed-checkpoint data never becomes partial data.
func (p *ConsentPrivacyExportContributor) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	var zero kernel.PrivacyExportFragmentCapture
	if p.Descriptor().Owner == "" || ctx == nil {
		return zero, identity.InvalidInputError{Field: "oauth_consent_privacy_export"}
	}
	tenant, subject, _, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	bounded, cancel := context.WithTimeout(ctx, p.maximumDuration)
	defer cancel()
	position, err := w.ReadTrackedLifecyclePosition(bounded, p)
	if err != nil {
		return zero, err
	}
	rows, err := w.Query(bounded, p, privacyConsentExportSQL(p.schema), string(tenant), string(subject), int32(privacyConsentExportMaxRows+1))
	if err != nil {
		return zero, err
	}
	selected, err := readPrivacyConsentExportRows(rows)
	if err != nil {
		return zero, err
	}
	data, err := encodePrivacyConsentExportRows(selected)
	if err != nil {
		return zero, err
	}
	defer clear(data)
	result := kernel.PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}
	if len(data) == 0 {
		return result, nil
	}
	// Native OAuth permits HTML punctuation in scope tokens. JSON's six-byte
	// escaping can exceed one Stage chunk at 255 rows; bounded chunks preserve
	// the complete canonical stream without lowering the established row cap.
	const chunkBytes = 512 << 10
	for offset := 0; offset < len(data); offset += chunkBytes {
		if err := w.Stage(bounded, p, data[offset:min(offset+chunkBytes, len(data))]); err != nil {
			return zero, err
		}
	}
	result.Classification = identity.PrivacyExportFragmentData
	return result, nil
}

// The validated quoted schema and original (tenant,user,client) primary key
// bound the complete subject range before Go orders opaque consent IDs. No
// current-client/state filter may hide retained consent. Bound scope JSON text
// before transfer and extract numeric UTC microseconds independent of DateStyle.
// granted_at is overwritten by explicit reconfirmation, not original creation.
// Base schema lacks expires_at: selecting it must fail rather than omit expiry.
func privacyConsentExportSQL(schema string) string {
	return `SELECT consent_id,client_id,
 CASE WHEN octet_length(scopes::text)<=4096 THEN scopes::text ELSE NULL END,
 (extract(epoch FROM granted_at)*1000000)::bigint,
 (extract(epoch FROM expires_at)*1000000)::bigint
 FROM ` + schema + `.consents WHERE tenant_id=$1 AND user_id=$2
 ORDER BY client_id LIMIT $3::integer`
}

func readPrivacyConsentExportRows(rows *kernel.WorkRows) ([]privacyConsentExportRow, error) {
	defer rows.Close()
	var selected []privacyConsentExportRow
	for rows.Next() {
		if len(selected) == privacyConsentExportMaxRows {
			return nil, identity.UnavailableError{}
		}
		var row privacyConsentExportRow
		var grantedAt int64
		var expiresAt *int64
		if err := rows.Scan(&row.id, &row.clientID, &row.scopesJSON, &grantedAt, &expiresAt); err != nil {
			return nil, err
		}
		row.grantedAt = time.UnixMicro(grantedAt).UTC()
		if expiresAt != nil {
			at := time.UnixMicro(*expiresAt).UTC()
			row.expiresAt = &at
		}
		selected = append(selected, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}

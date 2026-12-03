package oauthpostgres

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

// WorkRows permits 256 rows. Reserve the last row as an overflow sentinel;
// sorting an incomplete partition would make missing retained consent invisible.
const privacyConsentExportMaxRows = 255

// Native validatedScopes limits the joined scope field to 1024 ASCII bytes,
// 1..16 tokens and 128 bytes/token. A 4096-byte JSON-text projection bounds
// transport before decoding, including the native JSON array punctuation.
const privacyConsentExportMaxScopeJSON = 4096

type privacyConsentExportRow struct {
	id, clientID, scopesJSON string
	grantedAt                time.Time
	expiresAt                *time.Time
}

func encodePrivacyConsentExportRows(rows []privacyConsentExportRow) ([]byte, error) {
	if len(rows) > privacyConsentExportMaxRows {
		return nil, identity.UnavailableError{}
	}
	if len(rows) == 0 {
		return nil, nil
	}
	type portableRow struct {
		ID        string   `json:"id"`
		ClientID  string   `json:"client_id"`
		Scopes    []string `json:"scopes"`
		CreatedAt string   `json:"created_at"`
		ExpiresAt string   `json:"expires_at,omitempty"`
	}
	projected := make([]portableRow, 0, len(rows))
	for _, row := range rows {
		if !validPrivacyConsentExportTime(row.grantedAt) || len(row.scopesJSON) == 0 || len(row.scopesJSON) > privacyConsentExportMaxScopeJSON {
			return nil, identity.UnavailableError{}
		}
		var scopes []string
		if json.Unmarshal([]byte(row.scopesJSON), &scopes) != nil {
			return nil, identity.UnavailableError{}
		}
		// Reuse the native consent owner's ID/client/scope syntax, including
		// OIDC scope tokens and the aggregate scope-field budget. Version/time
		// here are constructor-only nonzero values: neither is exported or used
		// as authority. PostgreSQL's finite year-one timestamp is valid portable
		// data even when it equals Go's zero time; its real bounds are checked above.
		validated, err := oauth.NewConsent(oauth.ConsentSpec{ID: row.id, ClientID: row.clientID, Version: 1, Scopes: scopes, GrantedAt: time.UnixMicro(1)})
		if err != nil || !slices.Equal(scopes, validated.Scopes()) {
			return nil, identity.UnavailableError{}
		}
		output := portableRow{ID: row.id, ClientID: row.clientID, Scopes: scopes, CreatedAt: row.grantedAt.UTC().Format(time.RFC3339Nano)}
		if row.expiresAt != nil {
			// ConsentExpiryMigrationSource permits only a positive lifetime of
			// at most 24 hours. NULL retains unknown historical expiry; it is not
			// a claim of perpetual approval and must not become a made-up time.
			if !validPrivacyConsentExportTime(*row.expiresAt) || !row.expiresAt.After(row.grantedAt) || row.expiresAt.After(row.grantedAt.Add(24*time.Hour)) {
				return nil, identity.UnavailableError{}
			}
			output.ExpiresAt = row.expiresAt.UTC().Format(time.RFC3339Nano)
		}
		projected = append(projected, output)
	}
	// SQL follows the existing subject/client primary key to bound examined
	// work. Only this verified complete bounded result is ordered by the opaque
	// consent ID required by the canonical portable renderer.
	slices.SortFunc(projected, func(a, b portableRow) int { return strings.Compare(a.ID, b.ID) })
	for i := 1; i < len(projected); i++ {
		if projected[i].ID == projected[i-1].ID {
			return nil, identity.UnavailableError{}
		}
	}
	data, err := json.Marshal(projected)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return data, nil
}

func validPrivacyConsentExportTime(at time.Time) bool {
	utc := at.UTC()
	return utc.Year() >= 1 && utc.Year() <= 9999 && utc.Nanosecond()%1000 == 0
}

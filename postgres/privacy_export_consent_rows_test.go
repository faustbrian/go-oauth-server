package oauthpostgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPrivacyConsentExportRequiresOriginalNativeWork(t *testing.T) {
	for _, config := range []ConsentPrivacyExportConfig{
		{}, {Schema: "oauth_store"}, {Schema: "oauth_store", MaximumDuration: -time.Second},
		{Schema: "oauth_store", MaximumDuration: time.Minute + time.Nanosecond},
		{Schema: "bad.schema", MaximumDuration: time.Second},
	} {
		if owner, err := NewConsentPrivacyExportContributor(config); err == nil || owner != nil {
			t.Fatal("invalid bounded consent projection configuration was accepted")
		}
	}
	owner, err := NewConsentPrivacyExportContributor(ConsentPrivacyExportConfig{Schema: "oauth_store", MaximumDuration: time.Second})
	if err != nil || owner == nil || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "oauth-server", ContractID: "oauth-server/privacy-cut-v1", Version: 1}) {
		t.Fatal("wrong native consent owner", err)
	}
	for _, p := range []*ConsentPrivacyExportContributor{nil, {}, owner} {
		if position, err := p.CapturePrivacyExportCut(t.Context(), kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
			t.Fatal("consent contributor captured a cut outside the original Work")
		}
		if fragment, err := p.CapturePrivacyExportFragment(t.Context(), kernel.PrivacyExportFragmentWork{}); err == nil || fragment != (kernel.PrivacyExportFragmentCapture{}) {
			t.Fatal("consent contributor staged output outside the original Work")
		}
	}
	if position, err := owner.CapturePrivacyExportCut(nil, kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("nil capture context was accepted")
	}
	if fragment, err := owner.CapturePrivacyExportFragment(nil, kernel.PrivacyExportFragmentWork{}); err == nil || fragment != (kernel.PrivacyExportFragmentCapture{}) {
		t.Fatal("nil fragment context was accepted")
	}
}

func privacyConsentExportID(ordinal uint64) string {
	var id [16]byte
	binary.BigEndian.PutUint64(id[8:], ordinal)
	return base64.RawURLEncoding.EncodeToString(id[:])
}

func privacyConsentExportFixture(ordinal uint64) privacyConsentExportRow {
	return privacyConsentExportRow{
		id: privacyConsentExportID(ordinal), clientID: "client-web", scopesJSON: `["email", "openid", "profile"]`,
		grantedAt: time.Date(2026, 12, 3, 10, 11, 12, 123456000, time.UTC),
	}
}

func TestPrivacyConsentExportRowsPreserveClosedCanonicalConsentBytes(t *testing.T) {
	first, second := privacyConsentExportFixture(1), privacyConsentExportFixture(2)
	// SQL order follows the native subject/client primary key, not consent IDs.
	first.clientID, second.clientID = "z-client", "a-client"
	expires := first.grantedAt.Add(time.Hour).In(time.FixedZone("native-zone", 3600))
	first.expiresAt = &expires
	rows := []privacyConsentExportRow{second, first}
	before := append([]privacyConsentExportRow(nil), rows...)
	got, err := encodePrivacyConsentExportRows(rows)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"id":"` + first.id + `","client_id":"z-client","scopes":["email","openid","profile"],"created_at":"2026-12-03T10:11:12.123456Z","expires_at":"2026-12-03T11:11:12.123456Z"},{"id":"` + second.id + `","client_id":"a-client","scopes":["email","openid","profile"],"created_at":"2026-12-03T10:11:12.123456Z"}]`
	if string(got) != want || !reflect.DeepEqual(rows, before) {
		t.Fatal("projection changed canonical bytes, scopes, precision, complete-result ordering or selected input")
	}
	assertPrivacyConsentPortable(t, got)
}

func TestPrivacyConsentExportRowsExactAbsenceAndFiniteBound(t *testing.T) {
	for _, rows := range [][]privacyConsentExportRow{nil, {}} {
		if got, err := encodePrivacyConsentExportRows(rows); err != nil || got != nil {
			t.Fatal("exact absence emitted a marker or failure", err)
		}
	}
	rows := make([]privacyConsentExportRow, privacyConsentExportMaxRows+1)
	for i := range rows {
		rows[i] = privacyConsentExportFixture(uint64(i + 1))
	}
	if got, err := encodePrivacyConsentExportRows(rows[:privacyConsentExportMaxRows]); err != nil || len(got) == 0 {
		t.Fatal("complete maximum partition was rejected", err)
	}
	assertPrivacyConsentExportInvalid(t, rows)
}

func TestPrivacyConsentExportRowsRejectInvalidNativeMetadata(t *testing.T) {
	for name, mutate := range map[string]func(*privacyConsentExportRow){
		"empty consent":        func(r *privacyConsentExportRow) { r.id = "" },
		"noncanonical consent": func(r *privacyConsentExportRow) { r.id = "not-a-native-consent" },
		"empty client":         func(r *privacyConsentExportRow) { r.clientID = "" },
		"invalid client":       func(r *privacyConsentExportRow) { r.clientID = "client/id" },
		"oversized client":     func(r *privacyConsentExportRow) { r.clientID = strings.Repeat("a", 129) },
		"null scopes":          func(r *privacyConsentExportRow) { r.scopesJSON = "null" },
		"empty scopes":         func(r *privacyConsentExportRow) { r.scopesJSON = "[]" },
		"nonstring scope":      func(r *privacyConsentExportRow) { r.scopesJSON = "[42]" },
		"malformed scopes":     func(r *privacyConsentExportRow) { r.scopesJSON = "[" },
		"duplicate scopes":     func(r *privacyConsentExportRow) { r.scopesJSON = `["read","read"]` },
		"unsorted scopes":      func(r *privacyConsentExportRow) { r.scopesJSON = `["write","read"]` },
		"space in scope":       func(r *privacyConsentExportRow) { r.scopesJSON = `["read write"]` },
		"escaped quote":        func(r *privacyConsentExportRow) { r.scopesJSON = `["read\""]` },
		"escaped slash":        func(r *privacyConsentExportRow) { r.scopesJSON = `["read\\"]` },
		"oversized scope":      func(r *privacyConsentExportRow) { r.scopesJSON = `["` + strings.Repeat("a", 129) + `"]` },
		"oversized JSON":       func(r *privacyConsentExportRow) { r.scopesJSON = strings.Repeat(" ", 4096) + `["read"]` },
		"too many scopes": func(r *privacyConsentExportRow) {
			r.scopesJSON = `["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q"]`
		},
		"scope byte budget": func(r *privacyConsentExportRow) {
			values := make([]string, 9)
			for i := range values {
				values[i] = string(rune('a'+i)) + strings.Repeat("a", 127)
			}
			data, _ := json.Marshal(values)
			r.scopesJSON = string(data)
		},
		"creation before year one": func(r *privacyConsentExportRow) { r.grantedAt = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC) },
		"creation after year 9999": func(r *privacyConsentExportRow) { r.grantedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
		"creation precision":       func(r *privacyConsentExportRow) { r.grantedAt = r.grantedAt.Add(time.Nanosecond) },
		"expiry equal to approval": func(r *privacyConsentExportRow) { value := r.grantedAt; r.expiresAt = &value },
		"expiry before approval":   func(r *privacyConsentExportRow) { value := r.grantedAt.Add(-time.Microsecond); r.expiresAt = &value },
		"expiry over native TTL": func(r *privacyConsentExportRow) {
			value := r.grantedAt.Add(24*time.Hour + time.Microsecond)
			r.expiresAt = &value
		},
		"expiry precision": func(r *privacyConsentExportRow) {
			value := r.grantedAt.Add(time.Hour + time.Nanosecond)
			r.expiresAt = &value
		},
		"expiry after year 9999": func(r *privacyConsentExportRow) {
			r.grantedAt = time.Date(9999, 12, 31, 23, 0, 0, 0, time.UTC)
			value := r.grantedAt.Add(time.Hour)
			r.expiresAt = &value
		},
	} {
		t.Run(name, func(t *testing.T) {
			row := privacyConsentExportFixture(1)
			mutate(&row)
			assertPrivacyConsentExportInvalid(t, []privacyConsentExportRow{row})
		})
	}
	row := privacyConsentExportFixture(1)
	assertPrivacyConsentExportInvalid(t, []privacyConsentExportRow{row, row})
}

func TestPrivacyConsentExportRowsPreserveNativeBoundaryValues(t *testing.T) {
	for _, created := range []time.Time{
		time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), time.UnixMicro(-1).UTC(),
		time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC),
	} {
		row := privacyConsentExportFixture(1)
		row.grantedAt = created
		row.clientID = strings.Repeat("C", 128)
		data, err := encodePrivacyConsentExportRows([]privacyConsentExportRow{row})
		if err != nil {
			t.Fatal("native bounded approval timestamp was rejected", err)
		}
		assertPrivacyConsentPortable(t, data)
	}
	rows := make([]privacyConsentExportRow, privacyConsentExportMaxRows)
	for i := range rows {
		rows[i] = privacyConsentExportFixture(uint64(i + 1))
		// 1024 joined bytes, all legal OAuth scope tokens; JSON HTML escaping
		// makes the full complete fragment larger than one native Stage chunk.
		values := make([]string, 8)
		for j := range values {
			values[j] = strings.Repeat("<", 126) + string(rune('a'+j))
		}
		values[7] += "<"
		wire, _ := json.Marshal(values)
		// SQL jsonb text contains literal HTML punctuation, not JSON escaping.
		rows[i].scopesJSON = strings.ReplaceAll(string(wire), `\u003c`, "<")
	}
	data, err := encodePrivacyConsentExportRows(rows)
	if err != nil || len(data) <= (1<<20)-4096 {
		t.Fatal("complete native scope budget was truncated or rejected", len(data), err)
	}
	assertPrivacyConsentPortable(t, data)
}

func assertPrivacyConsentExportInvalid(t *testing.T, rows []privacyConsentExportRow) {
	t.Helper()
	before := append([]privacyConsentExportRow(nil), rows...)
	got, err := encodePrivacyConsentExportRows(rows)
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) || got != nil || err.Error() != (identity.UnavailableError{}).Error() {
		t.Fatal("invalid native projection produced bytes or a non-redacted failure")
	}
	if !reflect.DeepEqual(rows, before) {
		t.Fatal("invalid retained metadata was sorted or repaired")
	}
}

func assertPrivacyConsentPortable(t *testing.T, data []byte) {
	t.Helper()
	spec, sources := privacyConsentPortableFixture(t, data)
	var archive bytes.Buffer
	result, err := identity.WritePrivacyExportPortableFragmentsV1(t.Context(), &archive, spec, sources)
	if err != nil || result.Digest != sha256.Sum256(archive.Bytes()) || result.ByteLength != uint64(archive.Len()) {
		t.Fatal("native consent bytes are incompatible with the actual portable consumer", err)
	}
	var portable struct {
		Consents json.RawMessage `json:"consents"`
	}
	if err := json.Unmarshal(archive.Bytes(), &portable); err != nil || !bytes.Equal(portable.Consents, data) {
		t.Fatal("portable consumer changed or omitted native consent fields", err)
	}
}

func privacyConsentPortableFixture(t *testing.T, data []byte) (identity.PrivacyExportPortableSpecV1, []io.Reader) {
	t.Helper()
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	const id = "AQEBAQEBAQEBAQEBAQEBAQ"
	spec := identity.PrivacyExportSnapshotSpecV1{
		ExportID: id, TenantID: id, SubjectID: id, CommandID: id,
		IdentityVersion: 1, PrivacyEpoch: 1, LifecycleSequence: 1,
		RequestedAtMicroseconds: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC).UnixMicro(),
	}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		spec.Cuts = append(spec.Cuts, identity.PrivacyExportContributorCutV1{
			ContributorID: owner, ProjectionID: identity.PrivacyExportStagedSubjectV1, CheckpointPosition: 1,
		})
	}
	snapshot, err := key.SealSnapshotV1(spec)
	if err != nil {
		t.Fatal(err)
	}
	record := snapshot.Record()
	coreIdentity := []byte(`[{"id":"` + string(record.SubjectID) + `","status":"active"}]`)
	portable := identity.PrivacyExportPortableSpecV1{Snapshot: snapshot, MaximumBytes: 4 << 20}
	var sources []io.Reader
	for _, binding := range record.Contributors {
		fragment := identity.PrivacyExportFragmentV1{
			ExportID: record.ExportID, TenantID: record.TenantID, SubjectID: record.SubjectID, CommandID: record.CommandID,
			PrivacyEpoch: record.PrivacyEpoch, EvidenceKeyVersion: record.EvidenceKeyVersion, SnapshotDigest: record.Digest,
			ContributorID: binding.ContributorID, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
			ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
			RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint, SchemaMajor: 1,
			Classification: identity.PrivacyExportFragmentNotApplicable, ContentDigest: sha256.Sum256(nil),
		}
		var content []byte
		switch binding.ContributorID {
		case "identity":
			content = coreIdentity
		case "oauth-server":
			content = data
		}
		var source io.Reader
		if len(content) > 0 {
			fragment.Classification = identity.PrivacyExportFragmentData
			fragment.ContentLength, fragment.ContentDigest = uint64(len(content)), sha256.Sum256(content)
			source = bytes.NewReader(content)
		}
		portable.Fragments = append(portable.Fragments, fragment)
		sources = append(sources, source)
	}
	return portable, sources
}

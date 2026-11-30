package devicepostgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/jackc/pgx/v5"
)

type deviceRow func(...any) error

func (r deviceRow) Scan(dest ...any) error { return r(dest...) }

func validDeviceRow(dest ...any) error {
	zone := time.FixedZone("database", 2*60*60)
	created := time.Date(2026, time.November, 30, 12, 0, 0, 0, zone)
	*dest[0].(*string) = "abcdefghijklmnopqrstuA"
	*dest[1].(*string) = "tenant"
	*dest[2].(*string) = "client"
	*dest[3].(*uint32) = 1
	*dest[4].(*[]byte) = make([]byte, 32)
	*dest[5].(*[]byte) = make([]byte, 32)
	*dest[6].(*string) = "pending"
	*dest[7].(*string) = "1"
	*dest[8].(*string) = "abcdefghijklmnopqrstuA"
	*dest[9].(*time.Time) = created
	*dest[10].(*time.Time) = created.Add(time.Minute)
	*dest[11].(*time.Time) = created.Add(5 * time.Second)
	*dest[12].(*int64) = 5
	*dest[13].(*[]byte) = []byte(`{}`)
	return nil
}

func TestScanDevicePreservesCanonicalRowAndRedaction(t *testing.T) {
	r, err := scanDevice(deviceRow(validDeviceRow))
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "abcdefghijklmnopqrstuA" || r.Tenant != "tenant" || r.ClientID != "client" || r.LookupVersion != 1 || r.Version != 1 || r.LastCommand != "abcdefghijklmnopqrstuA" || r.Interval != 5*time.Second {
		t.Fatal("canonical device values changed")
	}
	if r.CreatedAt.Location() != time.UTC || r.ExpiresAt.Location() != time.UTC || r.NextPollAt.Location() != time.UTC || !r.CreatedAt.Equal(time.Date(2026, time.November, 30, 10, 0, 0, 0, time.UTC)) {
		t.Fatal("database timestamps did not retain canonical UTC instants")
	}
	if got := fmt.Sprintf("%+v", r); got != "native device record(redacted)" {
		t.Fatal("storage projection did not preserve record redaction")
	}
}

func TestScanDeviceRejectsMalformedNativeRows(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]any)
	}{
		{"invalid record ID", func(dest []any) { *dest[0].(*string) = "invalid" }},
		{"absent tenant", func(dest []any) { *dest[1].(*string) = "" }},
		{"absent client", func(dest []any) { *dest[2].(*string) = "" }},
		{"zero lookup version", func(dest []any) { *dest[3].(*uint32) = 0 }},
		{"short device digest", func(dest []any) { *dest[4].(*[]byte) = make([]byte, 31) }},
		{"long user digest", func(dest []any) { *dest[5].(*[]byte) = make([]byte, 33) }},
		{"zero row version", func(dest []any) { *dest[7].(*string) = "0" }},
		{"invalid row version", func(dest []any) { *dest[7].(*string) = "not-numeric" }},
		{"exhausted row version", func(dest []any) { *dest[7].(*string) = fmt.Sprint(uint64(math.MaxUint64)) }},
		{"zero creation", func(dest []any) { *dest[9].(*time.Time) = time.Time{} }},
		{"nonpositive lifetime", func(dest []any) { *dest[10].(*time.Time) = *dest[9].(*time.Time) }},
		{"short interval", func(dest []any) { *dest[12].(*int64) = 4 }},
		{"long interval", func(dest []any) { *dest[12].(*int64) = 61 }},
		{"absent details", func(dest []any) { *dest[13].(*[]byte) = nil }},
		{"oversized details", func(dest []any) { *dest[13].(*[]byte) = make([]byte, 65537) }},
		{"invalid details", func(dest []any) { *dest[13].(*[]byte) = []byte(`{`) }},
		{"unknown details field", func(dest []any) { *dest[13].(*[]byte) = []byte(`{"unknown":true}`) }},
		{"trailing details value", func(dest []any) { *dest[13].(*[]byte) = []byte(`{} {}`) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := scanDevice(deviceRow(func(dest ...any) error {
				if err := validDeviceRow(dest...); err != nil {
					return err
				}
				tc.mutate(dest)
				return nil
			}))
			if !errors.Is(err, oauth.ErrUnavailable) || r.ID != "" {
				t.Fatal("malformed native row was not rejected as unavailable")
			}
		})
	}
}

func TestScanDevicePreservesReadErrors(t *testing.T) {
	for _, want := range []error{pgx.ErrNoRows, context.Canceled, errors.New("read failed")} {
		_, err := scanDevice(deviceRow(func(...any) error { return want }))
		if err != want {
			t.Fatal("scan error changed")
		}
	}
}

type deviceQueryRow func(context.Context, string, ...any) pgx.Row

func (q deviceQueryRow) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	return q(ctx, query, args...)
}

func TestLookupUsesSelectedDigestAndPreservesAbsence(t *testing.T) {
	ctx := context.Background()
	digest := oauth.TokenDigest{KeyVersion: 7, Sum: [32]byte{1, 2, 3}}
	for _, user := range []bool{false, true} {
		column := "device_digest"
		if user {
			column = "user_digest"
		}
		t.Run(column, func(t *testing.T) {
			calls := 0
			query := deviceQueryRow(func(actual context.Context, query string, args ...any) pgx.Row {
				calls++
				if actual != ctx || !strings.Contains(query, ` FROM "oauth_store".devices WHERE tenant_id=$1 AND lookup_version=$2 AND `+column+`=$3`) || len(args) != 3 || args[0] != "tenant" || args[1] != uint32(7) {
					t.Fatal("lookup did not conserve the selected schema, tenant and digest version")
				}
				if got := args[2].([]byte); string(got) != string(digest.Sum[:]) {
					t.Fatal("lookup digest changed")
				}
				return deviceRow(func(...any) error { return pgx.ErrNoRows })
			})
			_, err := (storage{schema: `"oauth_store"`}).lookup(ctx, query, identity.TenantID("tenant"), digest, user)
			if !errors.Is(err, pgx.ErrNoRows) || calls != 1 {
				t.Fatal("lookup did not retain absence for the original retained-key loop")
			}
		})
	}
}

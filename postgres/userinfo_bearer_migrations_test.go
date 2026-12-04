package oauthpostgres

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestBearerUserInfoHistoryPreservesPrefixAndValidatesAllocation(t *testing.T) {
	base := MigrationSource{Schema: "oauth_store", Version: 7000}
	original, err := base.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	source := UserInfoBearerMigrationSource{Base: base, Schema: "oauth_store", Version: 7001}
	history, err := source.Load(context.Background())
	if err != nil || len(history) != 2 || history[0].Checksum() != original[0].Checksum() {
		t.Fatal("bearer history changed installed prefix", err)
	}
	for _, variant := range []string{"nil-base", "invalid-schema", "zero-version", "duplicate-version", "overflow-version"} {
		t.Run(variant, func(t *testing.T) {
			invalid := source
			switch variant {
			case "nil-base":
				invalid.Base = nil
			case "invalid-schema":
				invalid.Schema = "invalid.schema"
			case "zero-version":
				invalid.Version = 0
			case "duplicate-version":
				invalid.Version = base.Version
			case "overflow-version":
				invalid.Version = migrations.Version(math.MaxInt64) + 1
			}
			if _, err := invalid.Load(context.Background()); err == nil {
				t.Fatal("invalid migration allocation was accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("migration lost cancellation", err)
	}
	if _, err := source.Load(nil); err == nil {
		t.Fatal("migration accepted nil context")
	}
}

package oauthpostgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOrganizationDeletionIndexesAreSingleConcurrentForwardSteps(t *testing.T) {
	for name, source := range map[string]migrations.Source{
		"api-key":    OrganizationDeletionAPIKeyIndexMigrationSource{Schema: "oauth_store", Version: 9},
		"membership": OrganizationDeletionMembershipIndexMigrationSource{Schema: "oauth_store", Version: 9},
	} {
		steps, err := source.Load(context.Background())
		if err != nil || len(steps) != 1 || steps[0].Version() != 9 || steps[0].TransactionMode() != migrations.TransactionModeNone ||
			!strings.Contains(steps[0].UpSQL(), "CREATE INDEX CONCURRENTLY") || strings.Contains(steps[0].UpSQL(), "IF NOT EXISTS") || steps[0].DownSQL() != "" {
			t.Fatal(name, "index is not one concurrent forward step", err)
		}
	}
	for _, source := range []migrations.Source{
		OrganizationDeletionAPIKeyIndexMigrationSource{Schema: "bad schema", Version: 1},
		OrganizationDeletionMembershipIndexMigrationSource{Schema: "oauth_store"},
		OrganizationDeletionAPIKeyIndexMigrationSource{Schema: "oauth_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		if steps, err := source.Load(context.Background()); !errors.As(err, new(identity.InvalidInputError)) || steps != nil {
			t.Fatal("an invalid allocation returned a step", err)
		}
	}
}

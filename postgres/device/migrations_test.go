package devicepostgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
)

type migrationHistory struct {
	steps  []migrations.Migration
	err    error
	cancel context.CancelFunc
}

func (s migrationHistory) Load(context.Context) ([]migrations.Migration, error) {
	if s.cancel != nil {
		s.cancel()
	}
	return s.steps, s.err
}

func compositionBase(versions [6]migrations.Version) migrations.Source {
	base := oauthpostgres.MigrationSource{Schema: "oauth_store", Version: versions[0]}
	consent := oauthpostgres.ConsentMigrationSource{Base: base, Schema: "oauth_store", Version: versions[1]}
	workload := oauthpostgres.WorkloadMigrationSource{Base: consent, Schema: "oauth_store", Version: versions[2]}
	signing := oauthpostgres.SigningMigrationSource{Base: workload, Schema: "oauth_store", Version: versions[3]}
	expiry := oauthpostgres.ConsentExpiryMigrationSource{Base: signing, Schema: "oauth_store", Version: versions[4]}
	return oauthpostgres.WorkloadExchangeMigrationSource{Base: expiry, Schema: "oauth_store", Version: versions[5]}
}

func TestMigrationSourcesRetainInstalledChecksumsAndIndependentHistory(t *testing.T) {
	for _, tc := range []struct {
		name      string
		base      migrations.Source
		source    func(migrations.Source) migrations.Source
		names     []string
		checksums []string
	}{
		{
			name: "standalone",
			base: oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000},
			source: func(base migrations.Source) migrations.Source {
				return MigrationSource{Base: base, Schema: "oauth_store", Version: 7020}
			},
			names:     []string{"oauth_optional_device"},
			checksums: []string{"sha256:c5359cfaf8874108243939388fdc546d189c741affadd439510f98e1089e773c"},
		},
		{
			name: "composed",
			base: compositionBase([6]migrations.Version{7000, 7002, 7010, 7011, 7012, 7013}),
			source: func(base migrations.Source) migrations.Source {
				return CompositionMigrationSource{Base: base, Schema: "oauth_store", Version: 7020}
			},
			names: []string{"oauth_composed_device", "oauth_composed_device_validation"},
			checksums: []string{
				"sha256:d343bf0b4bab30aaa425146ce8519a1498737a335410a599340a874ff26172e7",
				"sha256:0a015745d518455c39fbfa53b76b163d8fa6f4e8f3808ea74a16fea3802ee054",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			prefix, err := tc.base.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			source := tc.source(tc.base)
			history, err := source.Load(ctx)
			if err != nil || len(history) != len(prefix)+len(tc.names) {
				t.Fatalf("history length = %d, error = %v", len(history), err)
			}
			for i, prior := range prefix {
				if history[i] != prior {
					t.Fatalf("installed prefix changed at %d", i)
				}
			}
			for i, suffix := range history[len(prefix):] {
				if suffix.Version() != 7020+migrations.Version(i) || suffix.Name() != tc.names[i] || suffix.Checksum().String() != tc.checksums[i] || suffix.DownSQL() != "" || suffix.TransactionMode() != migrations.TransactionModeDefault {
					t.Fatalf("installed device migration identity changed: %s", suffix.Checksum())
				}
			}
			history[0] = history[len(history)-1]
			reloaded, err := source.Load(ctx)
			if err != nil || reloaded[0] != prefix[0] {
				t.Fatal("caller mutation changed source history", err)
			}
		})
	}
}

func TestCompositionReconstructsCanonicalHistoryAtOriginalVersions(t *testing.T) {
	base := compositionBase([6]migrations.Version{2, 7, 10, 35, 89, 144})
	history, err := (CompositionMigrationSource{Base: base, Schema: "oauth_store", Version: 233}).Load(context.Background())
	if err != nil || len(history) != 8 || history[0].Version() != 2 || history[5].Version() != 144 {
		t.Fatal("valid original version allocations were not retained", err)
	}
}

func TestMigrationSourcesRetainMaximumPermanentVersionAllocations(t *testing.T) {
	ctx := context.Background()
	maximum := migrations.Version(math.MaxInt64)
	standalone, err := (MigrationSource{
		Base:   oauthpostgres.MigrationSource{Schema: "oauth_store", Version: 7000},
		Schema: "oauth_store", Version: maximum,
	}).Load(ctx)
	if err != nil || len(standalone) != 2 || standalone[1].Version() != maximum {
		t.Fatal("standalone maximum version allocation changed", err)
	}
	composed, err := (CompositionMigrationSource{
		Base:   compositionBase([6]migrations.Version{7000, 7002, 7010, 7011, 7012, 7013}),
		Schema: "oauth_store", Version: maximum - 1,
	}).Load(ctx)
	if err != nil || len(composed) != 8 || composed[7].Version() != maximum {
		t.Fatal("composed maximum version allocation changed", err)
	}
}

func TestCompositionRejectsUnknownModifiedAndReorderedHistory(t *testing.T) {
	ctx := context.Background()
	base, err := compositionBase([6]migrations.Version{7000, 7002, 7010, 7011, 7012, 7013}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{"sql", "name", "transaction", "down", "schema", "version-order"} {
		t.Run(mutation, func(t *testing.T) {
			modified := append([]migrations.Migration(nil), base...)
			prior := modified[2]
			version, name, mode, up, down := prior.Version(), prior.Name(), prior.TransactionMode(), prior.UpSQL(), prior.DownSQL()
			switch mutation {
			case "sql":
				up += "\n"
			case "name":
				name = "unknown_workload"
			case "transaction":
				mode = migrations.TransactionModeNone
			case "down":
				down = "SELECT 1;"
			case "schema":
				up = strings.ReplaceAll(up, "oauth_store", "other_store")
			case "version-order":
				version = modified[1].Version()
			}
			modified[2], err = migrations.NewMigration(version, name, mode, up, down)
			if err != nil {
				t.Fatal(err)
			}
			assertInvalidMigration(t, CompositionMigrationSource{Base: migrationHistory{steps: modified}, Schema: "oauth_store", Version: 7020}, "oauth_device_composition_migration")
		})
	}
	for _, history := range [][]migrations.Migration{
		nil,
		base[:5],
		append(append([]migrations.Migration(nil), base...), base[5]),
		{base[0], base[2], base[1], base[3], base[4], base[5]},
	} {
		assertInvalidMigration(t, CompositionMigrationSource{Base: migrationHistory{steps: history}, Schema: "oauth_store", Version: 7020}, "oauth_device_composition_migration")
	}
	assertInvalidMigration(t, CompositionMigrationSource{Base: migrationHistory{steps: base}, Schema: "other_store", Version: 7020}, "oauth_device_composition_migration")
}

func TestStandaloneRetainsItsOriginalHistoryAcceptanceRules(t *testing.T) {
	first, err := migrations.NewMigration(10, "custom_history", migrations.TransactionModeNone, "SELECT 1;", "SELECT 2;")
	if err != nil {
		t.Fatal(err)
	}
	second, err := migrations.NewMigration(5, "earlier_history", migrations.TransactionModeDefault, "SELECT 3;", "")
	if err != nil {
		t.Fatal(err)
	}
	base := migrationHistory{steps: []migrations.Migration{first, second}}
	history, err := (MigrationSource{Base: base, Schema: "oauth_store", Version: 7020}).Load(context.Background())
	if err != nil || len(history) != 3 || history[0] != first || history[1] != second {
		t.Fatal("standalone source gained composition-only history restrictions", err)
	}
	assertInvalidMigration(t, MigrationSource{Base: migrationHistory{}, Schema: "oauth_store", Version: 7020}, "oauth_device_migration")
	assertInvalidMigration(t, MigrationSource{Base: base, Schema: "oauth_store", Version: 10}, "oauth_device_migration")
}

func TestMigrationSourcesRejectInvalidInputsAndPreserveFailures(t *testing.T) {
	base := compositionBase([6]migrations.Version{7000, 7002, 7010, 7011, 7012, 7013})
	for _, composed := range []bool{false, true} {
		field := "oauth_device_migration"
		newSource := func(base migrations.Source, schema string, version migrations.Version) migrations.Source {
			return MigrationSource{Base: base, Schema: schema, Version: version}
		}
		maximumVersion := migrations.Version(math.MaxInt64) + 1
		if composed {
			field = "oauth_device_composition_migration"
			maximumVersion--
			newSource = func(base migrations.Source, schema string, version migrations.Version) migrations.Source {
				return CompositionMigrationSource{Base: base, Schema: schema, Version: version}
			}
		}
		for _, schema := range []string{"", "public", "identity", "information_schema", "pg_catalog", "OAuth", "1oauth", "oauth-store", strings.Repeat("a", 64)} {
			assertInvalidMigration(t, newSource(base, schema, 7020), field)
		}
		assertInvalidMigration(t, newSource(nil, "oauth_store", 7020), field)
		assertInvalidMigration(t, newSource(base, "oauth_store", 0), field)
		assertInvalidMigration(t, newSource(base, "oauth_store", 7013), field)
		assertInvalidMigration(t, newSource(base, "oauth_store", maximumVersion), field)
		source := newSource(base, "oauth_store", 7020)
		if _, err := source.Load(nil); err == nil {
			t.Fatal("nil context accepted")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation lost", err)
		}
		if _, err := newSource(nil, "oauth_store", 7020).Load(ctx); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("invalid-input precedence changed", err)
		}
		failed := errors.New("base unavailable")
		if _, err := newSource(migrationHistory{err: failed}, "oauth_store", 7020).Load(context.Background()); !errors.Is(err, failed) {
			t.Fatal("base failure concealed", err)
		}
		prefix, err := base.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel = context.WithCancel(context.Background())
		if _, err := newSource(migrationHistory{steps: prefix, cancel: cancel}, "oauth_store", 7020).Load(ctx); err != nil {
			t.Fatal("new cancellation boundary introduced after successful base load", err)
		}
		for _, schema := range []string{"_oauth_2", strings.Repeat("a", 63)} {
			selected := oauthpostgres.MigrationSource{Schema: schema, Version: 7000}
			if _, err := (MigrationSource{Base: selected, Schema: schema, Version: 7020}).Load(context.Background()); err != nil {
				t.Fatal("valid dedicated namespace rejected", err)
			}
		}
	}
}

func assertInvalidMigration(t *testing.T, source migrations.Source, field string) {
	t.Helper()
	var invalid identity.InvalidInputError
	if history, err := source.Load(context.Background()); len(history) != 0 || !errors.As(err, &invalid) || invalid.Field != field {
		t.Fatalf("unsupported migration accepted or changed error: %v", err)
	}
}

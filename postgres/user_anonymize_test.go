package oauthpostgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

func userAnonymizeTestConfig(t *testing.T) UserAnonymizeConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	return UserAnonymizeConfig{Schema: "oauth_store", Consumer: UserAnonymizeOAuthServerConsumerID, MaximumDuration: time.Second,
		ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
}

func TestUserAnonymizeContributorRefusesInvalidConfiguration(t *testing.T) {
	pool, err := database.Connect(context.Background(), database.Config{DSN: "postgres://127.0.0.1:1/unused?sslmode=disable", StartupPolicy: database.StartupLazy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Shutdown(context.Background()) })
	good := userAnonymizeTestConfig(t)
	for _, consumer := range []string{UserAnonymizeOAuthServerConsumerID, UserAnonymizeOIDCConsumerID} {
		c := good
		c.Consumer = consumer
		if _, err := NewUserAnonymizeContributor(pool, c); err != nil {
			t.Fatal("valid consumer refused", consumer, err)
		}
	}
	for name, mutate := range map[string]func(*UserAnonymizeConfig){
		"schema":    func(c *UserAnonymizeConfig) { c.Schema = "Bad Schema" },
		"consumer":  func(c *UserAnonymizeConfig) { c.Consumer = "oauth-server/device" },
		"duration":  func(c *UserAnonymizeConfig) { c.MaximumDuration = 6 * time.Second },
		"repeated":  func(c *UserAnonymizeConfig) { c.RetainedSchemas = []string{"oauth_store"} },
		"retained":  func(c *UserAnonymizeConfig) { c.RetainedSchemas = []string{"Bad Schema"} },
		"contract":  func(c *UserAnonymizeConfig) { c.ConsumerContract = kernel.StatusConsumerContract{} },
		"retention": func(c *UserAnonymizeConfig) { c.RetentionPolicyVersion = 0 },
		"current":   func(c *UserAnonymizeConfig) { c.CurrentKeyVersion = 6 },
		"key map": func(c *UserAnonymizeConfig) {
			c.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: c.RetainedKeys[5]}
			c.CurrentKeyVersion = 7
		},
	} {
		c := good
		mutate(&c)
		var invalid identity.InvalidInputError
		if _, err := NewUserAnonymizeContributor(pool, c); !errors.As(err, &invalid) {
			t.Fatal("invalid configuration accepted", name, err)
		}
	}
	if _, err := NewUserAnonymizeContributor(nil, good); err == nil {
		t.Fatal("nil pool accepted")
	}
	if text := fmt.Sprintf("%v %+v", good, UserAnonymizeResult{}); strings.Contains(text, "oauth_store") || !strings.Contains(text, "redacted") {
		t.Fatal("configuration or result formatting leaked", text)
	}
}

func TestUserAnonymizeMigrationSourcesBindSchemaAndOrder(t *testing.T) {
	ctx := context.Background()
	for name, source := range map[string]migrations.Source{
		"checkpoint": UserAnonymizeMigrationSource{Schema: "oauth_store", Version: 1},
		"device":     UserAnonymizeDeviceIndexMigrationSource{Schema: "oauth_store", IssuanceVersion: 1, GrantVersion: 2},
		"pairwise":   UserAnonymizePairwiseIndexMigrationSource{Schema: "oauth_store", SubjectVersion: 1, GrantVersion: 2},
		"hint":       UserAnonymizeHintIndexMigrationSource{Schema: "oauth_store", Version: 1},
	} {
		steps, err := source.Load(ctx)
		if err != nil || len(steps) == 0 {
			t.Fatal("valid source refused", name, err)
		}
		for _, step := range steps {
			if strings.Contains(step.UpSQL(), "@schema@") || !strings.Contains(step.UpSQL(), `"oauth_store".`) {
				t.Fatal("schema not bound", name, step.Name())
			}
		}
	}
	for name, source := range map[string]migrations.Source{
		"zero":      UserAnonymizeMigrationSource{Schema: "oauth_store"},
		"schema":    UserAnonymizeMigrationSource{Schema: "Bad", Version: 1},
		"unordered": UserAnonymizeDeviceIndexMigrationSource{Schema: "oauth_store", IssuanceVersion: 2, GrantVersion: 2},
		"reversed":  UserAnonymizePairwiseIndexMigrationSource{Schema: "oauth_store", SubjectVersion: 3, GrantVersion: 2},
	} {
		var invalid identity.InvalidInputError
		if _, err := source.Load(ctx); !errors.As(err, &invalid) {
			t.Fatal("invalid source accepted", name, err)
		}
	}
}

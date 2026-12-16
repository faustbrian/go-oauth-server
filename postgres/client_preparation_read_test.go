package oauthpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestClientMutationPreparationReadClassifiesDenialsAndAvailability(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, operation := range []struct {
		name string
		kind transition
	}{
		{name: "delete", kind: deleteManagedClient},
		{name: "update", kind: updateManagedClient},
		{name: "rotation_unchanged", kind: rotateManagedSecret},
	} {
		t.Run(operation.name, func(t *testing.T) {
			for _, test := range []struct {
				name          string
				ctx           context.Context
				readErr       error
				state         string
				version       uint64
				public        bool
				requestPublic bool
				want          error
			}{
				{name: "current_basic", state: "active", version: 3},
				{name: "current_public", state: "active", version: 3, public: true, requestPublic: true},
				{name: "absent_native_sentinel", readErr: oauth.ErrInvalidClient, want: identity.ForbiddenError{}},
				{name: "deleted", state: "deleted", version: 3, want: identity.ForbiddenError{}},
				{name: "wrong_version", state: "active", version: 2, want: identity.ForbiddenError{}},
				{name: "basic_to_public", state: "active", version: 3, requestPublic: true},
				{name: "public_to_basic", state: "active", version: 3, public: true},
				{name: "unavailable_or_invalid_registration", readErr: oauth.ErrUnavailable, want: oauth.ErrUnavailable},
				{name: "cancelled_read", readErr: context.Canceled, want: context.Canceled},
				{name: "read_deadline", readErr: context.DeadlineExceeded, want: context.DeadlineExceeded},
				{name: "cancelled_invocation", ctx: cancelled, readErr: oauth.ErrInvalidClient, want: context.Canceled},
			} {
				t.Run(test.name, func(t *testing.T) {
					ctx := test.ctx
					if ctx == nil {
						ctx = context.Background()
					}
					want := test.want
					if operation.kind == updateManagedClient && test.public != test.requestPublic {
						want = identity.ForbiddenError{}
					}
					if operation.kind == rotateManagedSecret && (test.readErr != nil || test.ctx != nil) {
						want = identity.ForbiddenError{}
					}
					p := &phase{
						store:            &Store{config: Config{ClientSecretRotation: true}},
						clientManagement: &oauth.ClientManagementExecution{Request: oauth.ClientManagementRequest{Version: 3, Public: test.requestPublic}},
						input:            phaseInput{Transition: operation.kind},
					}
					record := managedClientRecord{Client: oauth.Client{Public: test.public}, State: test.state, Version: test.version}
					got := p.validateClientPreparationRead(ctx, record, test.readErr)
					var forbidden identity.ForbiddenError
					_, wantsForbidden := want.(identity.ForbiddenError)
					if wantsForbidden {
						if !errors.As(got, &forbidden) {
							t.Fatal("known native denial did not remain a canonical forbidden result")
						}
					} else if got != want {
						t.Fatal("preparation changed the exact availability or cancellation classification")
					}
				})
			}
		})
	}
}

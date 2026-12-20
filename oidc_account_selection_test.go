package oauthserver_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// This proves only core dispatch/projection conservation. Actual original A
// and selected B authority, source commitment and one-use persistence are
// independently proved by the native PostgreSQL and Reference HTTPS tests.
func TestOIDCAccountSelectionCoreRequiresExplicitBoundedProfile(t *testing.T) {
	for _, variant := range []string{"selected", "missing browser", "max age zero", "max age positive", "pairwise", "unaware consent adapter", "unaware immediate-code adapter"} {
		t.Run(variant, func(t *testing.T) {
			sessions, bearer, now, _ := coreSessionFixture(t)
			config := coreConfig(t, now)
			config.OIDCScopes, _ = oauth.NewOIDCScopeCatalog([]string{"openid"})
			config.Clients[0].Scopes = append(config.Clients[0].Scopes, "openid")
			request := coreAuthorization()
			request.Scopes = append(request.Scopes, "openid")
			request.Prompt = "select_account"
			credential, _ := session.NewSessionSetCredential()
			browser := &oauth.AccountSelectionBrowser{Scope: session.SessionSetScope{TenantID: "tenant", Origin: config.Issuer.String(), Audience: "identity-service", ContainerID: "original-container"}, Credential: credential}
			expected := oauth.AccountSelectionRequired
			switch variant {
			case "missing browser":
				browser = nil
			case "max age zero":
				request.MaxAge = new(uint32(0))
			case "max age positive":
				request.MaxAge = new(uint32(30))
			case "pairwise":
				registration, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
				if err != nil {
					t.Fatal(err)
				}
				config.Clients[0].SubjectRegistration = &registration
			case "unaware consent adapter":
				expected = oauth.ConsentRequired
			case "unaware immediate-code adapter":
				expected = oauth.AuthorizationRedirect
			}
			calls := 0
			store := authorizationStore{call: func(_ context.Context, c oauth.AuthorizationCommand) (oauth.AuthorizeResult, error) {
				calls++
				if c.AccountSelection != browser || c.Request.Prompt != "select_account" || c.Request.State != request.State || c.Request.CodeChallenge != request.CodeChallenge {
					t.Fatal("core lost original selection/protocol dispatch")
				}
				token, err := oauth.NewToken()
				out := oauth.AuthorizeResult{Outcome: expected, Continuation: token, Request: c.Request, ExpiresAt: now.Add(time.Minute)}
				if expected == oauth.AuthorizationRedirect {
					out.Code, out.Continuation = token, oauth.Token{}
				}
				return out, err
			}}
			extension := subjectExtension{validate: func(oauth.OIDCAuthorizationInput) (oauth.OIDCAuthorizationProjection, error) {
				mode := oauth.OIDCAuthenticationCurrent
				if request.MaxAge != nil {
					mode = oauth.OIDCAuthenticationFresh
				}
				return oauth.OIDCAuthorizationProjection{Accepted: true, Authentication: mode}, nil
			}}
			service, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: store, OIDC: extension})
			if err != nil {
				t.Fatal(err)
			}
			out, err := service.Authorize(t.Context(), oauth.AuthorizeRequest{TenantID: "tenant", Session: bearer, Request: request, Network: "192.0.2.1", AccountSelection: browser})
			switch variant {
			case "selected", "max age zero", "max age positive":
				if err != nil || out.Outcome != oauth.AccountSelectionRequired || calls != 1 {
					t.Fatal("explicit bounded core selection denied", err)
				}
			case "unaware consent adapter", "unaware immediate-code adapter":
				if !errors.Is(err, oauth.ErrUnavailable) || out.Code != (oauth.Token{}) || out.Continuation != (oauth.Token{}) {
					t.Fatal("unaware adapter skipped actual selection", err)
				}
			default:
				if !errors.Is(err, oauth.ErrAccessDenied) || calls != 0 || out.Code != (oauth.Token{}) {
					t.Fatal("unsupported profile reached native owner", err)
				}
			}
		})
	}
}

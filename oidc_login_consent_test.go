package oauthserver_test

import (
	"net/url"
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
)

func TestOIDCLoginConsentPromptPreservesOriginalProtocolRequest(t *testing.T) {
	for _, prompt := range []string{"login consent", "consent login"} {
		q := url.Values{"response_type": {"code"}, "client_id": {"rp"}, "redirect_uri": {"https://rp.example/callback"}, "scope": {"openid"}, "state": {"original-state"}, "nonce": {"original-nonce"}, "code_challenge_method": {"S256"}, "code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "resource": {"https://resource.example"}, "prompt": {prompt}}
		parsed, err := oauth.ParseAuthorizationQueryWithOIDC(q.Encode())
		if err != nil || parsed.Prompt != prompt || parsed.State != "original-state" || parsed.Nonce != "original-nonce" || parsed.MaxAge != nil {
			t.Errorf("combined prompt lost original protocol request: %v", err)
		}
		if _, err := oauth.ParseAuthorizationQuery(q.Encode()); err == nil {
			t.Fatal("combined OIDC prompt admitted by ordinary OAuth parser")
		}
		for _, invalid := range []string{"", "none login", "consent none", "login none consent", "login login", "consent consent", "login consent login", "login select_account", "LOGIN consent", "login  consent", "login\tconsent"} {
			q.Set("prompt", invalid)
			if _, err := oauth.ParseAuthorizationQueryWithOIDC(q.Encode()); err == nil {
				t.Fatal("unselected or duplicate prompt admitted")
			}
		}
	}
}

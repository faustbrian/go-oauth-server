package oauthserver_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

// The trusted reader seam isolates root admission and principal lifetime;
// signature, durable issuance and current membership remain native-owned.
func TestSessionAccessHumanMembershipResourcePreservesWireAndEvidenceBounds(t *testing.T) {
	for _, size := range []int{2049, 16384} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
			config, projection := humanMembershipFixture(&now)
			reads := 0
			wire := strings.Repeat("x", size-4) + ".y.z"
			reader := humanMembershipReader(func(_ context.Context, token string) (oauth.HumanMembershipResourceAccessProjection, error) {
				reads++
				if token != wire {
					t.Fatal("root changed the exact borrowed wire representation")
				}
				if reads > 1 {
					return oauth.HumanMembershipResourceAccessProjection{}, oauth.ErrUnavailable
				}
				return projection, nil
			})
			request := oauth.ResourceVerifyRequest{AccessToken: wire, Scope: "identity:read"}
			ordinary, err := oauth.NewHumanMembershipResourceVerifier(config, reader)
			if err != nil {
				t.Fatal(err)
			}
			if denied, err := ordinary.Verify(t.Context(), request); !errors.Is(err, oauth.ErrInvalidResourceToken) || denied.Subject() != "" || reads != 0 {
				t.Fatal("ordinary member verification broadened opaque admission", err)
			}
			private, err := oauth.NewSessionAccessHumanMembershipResourceVerifier(config, reader)
			if err != nil {
				t.Fatal(err)
			}
			for _, invalid := range []string{strings.Repeat("x", 16385), wire + "\n", ""} {
				if denied, err := private.Verify(t.Context(), oauth.ResourceVerifyRequest{AccessToken: invalid, Scope: request.Scope}); !errors.Is(err, oauth.ErrInvalidResourceToken) || denied.Subject() != "" || reads != 0 {
					t.Fatal("private member wire bound did not reject before native read", err)
				}
			}
			first, err := private.Verify(t.Context(), request)
			if err != nil || reads != 1 || first.Subject() != projection.Access.UserID || first.OrganizationID() != config.OrganizationID || first.MembershipEvidence() != projection.Membership || first.ValidUntil() != projection.Membership.ValidUntil || first.RequireScope(request.Scope) != nil {
				t.Fatal("private member verification lost exact original evidence", err)
			}
			copy := first
			now = first.ValidUntil().Add(-time.Nanosecond)
			warm, err := private.Verify(t.Context(), request)
			if err != nil || reads != 1 || warm.MembershipEvidence() != first.MembershipEvidence() || warm.ValidUntil() != first.ValidUntil() {
				t.Fatal("private member cache renewed original evidence", err)
			}
			now = first.ValidUntil()
			if denied, err := private.Verify(t.Context(), request); !errors.Is(err, oauth.ErrUnavailable) || denied.Subject() != "" || reads != 2 || copy.RequireScope(request.Scope) == nil {
				t.Fatal("expired member evidence survived unavailable current authority", err)
			}
		})
	}
}

func TestSessionAccessHumanMembershipResourceRetainsPrivateSignatureBoundary(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	config, projection := humanMembershipFixture(&now)
	config.Verification.Cache = oauth.ResourceCachePolicy{}
	authority, err := oauth.NewSigningAuthority(config.Verification.Clock, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.AddKey("member-session", private); err != nil {
		t.Fatal(err)
	}
	keys, err := authority.PublicKeys(t.Context())
	if err != nil || len(keys) != 1 {
		t.Fatal("publish member-session signing key", err)
	}
	if err := authority.Activate(keys[0].Kid); err != nil {
		t.Fatal(err)
	}
	signer, err := oauth.NewSigningService(authority, &sessionAccessSigningLifecycle{retainedVerificationKey: retainedVerificationKey{key: keys[0]}})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"bounded-test-provenance":"` + strings.Repeat("m", 3000) + `"}`)
	token, _, err := signer.SignSessionAccessJWT(t.Context(), payload, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil || len(wire) <= 2048 {
		t.Fatal("signed fixture did not cross the opaque limit", err)
	}
	verifier, err := oauth.NewSessionAccessHumanMembershipResourceVerifier(config, humanMembershipReader(func(ctx context.Context, borrowed string) (oauth.HumanMembershipResourceAccessProjection, error) {
		proof, err := signer.VerifySessionAccessJWT(ctx, borrowed)
		if err != nil || string(proof.Payload()) != string(payload) {
			return oauth.HumanMembershipResourceAccessProjection{}, oauth.ErrInvalidResourceToken
		}
		return projection, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.ResourceVerifyRequest{AccessToken: wire, Scope: "identity:read"}
	if principal, err := verifier.Verify(t.Context(), request); err != nil || principal.Subject() != projection.Access.UserID || principal.RequireScope(request.Scope) != nil {
		t.Fatal("valid large signed member fixture was rejected", err)
	}
	idToken, _, err := signer.SignCompact(t.Context(), payload, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	idWire, err := idToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(wire, ".")
	parts[2] = strings.Repeat("A", 86)
	for _, invalid := range []string{idWire, strings.Join(parts, "."), wire + ".extra"} {
		request.AccessToken = invalid
		if denied, err := verifier.Verify(t.Context(), request); !errors.Is(err, oauth.ErrInvalidResourceToken) || denied.Subject() != "" {
			t.Fatal("root selector bypassed private purpose, signature or compact structure", err)
		}
	}
}

func TestSessionAccessHumanMembershipResourceRetainsPolicyAndExpiryChecks(t *testing.T) {
	for name, change := range map[string]func(*oauth.HumanMembershipResourceAccessProjection){
		"foreign member":       func(p *oauth.HumanMembershipResourceAccessProjection) { p.Membership.UserID = "other" },
		"foreign organization": func(p *oauth.HumanMembershipResourceAccessProjection) { p.Membership.OrganizationID = "other" },
		"foreign resource":     func(p *oauth.HumanMembershipResourceAccessProjection) { p.Access.Resource = "https://other.example" },
		"wrong token kind":     func(p *oauth.HumanMembershipResourceAccessProjection) { p.Access.Kind = oauth.TokenRefresh },
		"expired credential": func(p *oauth.HumanMembershipResourceAccessProjection) {
			p.Access.CredentialExpiresAt = p.Access.ReadStartedAt
		},
		"expired membership": func(p *oauth.HumanMembershipResourceAccessProjection) {
			p.Membership.ValidUntil = p.Access.ReadStartedAt
		},
		"renewed membership": func(p *oauth.HumanMembershipResourceAccessProjection) {
			p.Membership.ValidUntil = p.Membership.ReadStartedAt.Add(21 * time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
			config, projection := humanMembershipFixture(&now)
			change(&projection)
			verifier, err := oauth.NewSessionAccessHumanMembershipResourceVerifier(config, humanMembershipReader(func(context.Context, string) (oauth.HumanMembershipResourceAccessProjection, error) {
				return projection, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			request := oauth.ResourceVerifyRequest{AccessToken: strings.Repeat("x", 3000) + ".y.z", Scope: "identity:read"}
			if principal, err := verifier.Verify(t.Context(), request); err == nil || principal.Subject() != "" || principal.RequireScope(request.Scope) == nil {
				t.Fatal("private member selection bypassed existing policy or expiry", err)
			}
		})
	}
}

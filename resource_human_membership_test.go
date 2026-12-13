package oauthserver_test

import (
	"context"
	"errors"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

type humanMembershipReader func(context.Context, string) (oauth.HumanMembershipResourceAccessProjection, error)

func (r humanMembershipReader) ReadHumanMembershipResourceAccess(ctx context.Context, token string) (oauth.HumanMembershipResourceAccessProjection, error) {
	return r(ctx, token)
}

func humanMembershipFixture(now *time.Time) (oauth.HumanMembershipResourceVerificationConfig, oauth.HumanMembershipResourceAccessProjection) {
	base, access := resourceCacheFixture(now)
	config := oauth.HumanMembershipResourceVerificationConfig{Verification: base, OrganizationID: "organization"}
	evidence := oauth.HumanMembershipResourceEvidence{
		TenantID: base.TenantID, OrganizationID: config.OrganizationID, UserID: access.UserID,
		OrganizationVersion: 3, OrganizationCredentialVersion: 2, MemberVersion: 5, AuthorizationVersion: 7,
		ReadStartedAt: now.Add(-4 * time.Second), VerifiedAt: now.Add(-3 * time.Second), ValidUntil: now.Add(16 * time.Second),
	}
	return config, oauth.HumanMembershipResourceAccessProjection{Access: access, Membership: evidence}
}

func TestHumanMembershipResourceVerifierRequiresExactCurrentMember(t *testing.T) {
	for name, change := range map[string]func(*oauth.HumanMembershipResourceAccessProjection){
		"missing membership": func(p *oauth.HumanMembershipResourceAccessProjection) {
			p.Membership = oauth.HumanMembershipResourceEvidence{}
		},
		"foreign member": func(p *oauth.HumanMembershipResourceAccessProjection) { p.Membership.UserID = "other-human" },
		"foreign tenant": func(p *oauth.HumanMembershipResourceAccessProjection) { p.Membership.TenantID = "other-tenant" },
		"foreign organization": func(p *oauth.HumanMembershipResourceAccessProjection) {
			p.Membership.OrganizationID = "other-organization"
		},
		"missing aggregate version":     func(p *oauth.HumanMembershipResourceAccessProjection) { p.Membership.OrganizationVersion = 0 },
		"missing credential version":    func(p *oauth.HumanMembershipResourceAccessProjection) { p.Membership.OrganizationCredentialVersion = 0 },
		"missing member version":        func(p *oauth.HumanMembershipResourceAccessProjection) { p.Membership.MemberVersion = 0 },
		"missing member policy version": func(p *oauth.HumanMembershipResourceAccessProjection) { p.Membership.AuthorizationVersion = 0 },
		"missing verification":          func(p *oauth.HumanMembershipResourceAccessProjection) { p.Membership.VerifiedAt = time.Time{} },
		"verification before read": func(p *oauth.HumanMembershipResourceAccessProjection) {
			p.Membership.VerifiedAt = p.Membership.ReadStartedAt.Add(-time.Nanosecond)
		},
		"future verification": func(p *oauth.HumanMembershipResourceAccessProjection) {
			p.Membership.VerifiedAt = p.Access.ReadStartedAt.Add(time.Nanosecond)
		},
		"renewed membership deadline": func(p *oauth.HumanMembershipResourceAccessProjection) {
			p.Membership.ValidUntil = p.Membership.ReadStartedAt.Add(20*time.Second + time.Nanosecond)
		},
		"stale membership": func(p *oauth.HumanMembershipResourceAccessProjection) {
			p.Membership.ReadStartedAt = p.Access.ReadStartedAt.Add(-21 * time.Second)
			p.Membership.VerifiedAt = p.Membership.ReadStartedAt
			p.Membership.ValidUntil = p.Access.ReadStartedAt.Add(-time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
			config, projection := humanMembershipFixture(&now)
			change(&projection)
			verifier, err := oauth.NewHumanMembershipResourceVerifier(config, humanMembershipReader(func(context.Context, string) (oauth.HumanMembershipResourceAccessProjection, error) {
				return projection, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			principal, err := verifier.Verify(context.Background(), oauth.ResourceVerifyRequest{AccessToken: "opaque-human-access", Scope: "identity:read"})
			if err == nil || principal.Subject() != "" || principal.OrganizationID() != "" || principal.RequireScope("identity:read") == nil {
				t.Fatal("foreign, missing or stale membership granted authority", err)
			}
		})
	}
}

func TestHumanMembershipResourceVerifierPreservesExactEvidenceAndEarliestDeadline(t *testing.T) {
	for _, source := range []string{"membership", "access", "credential", "token"} {
		t.Run(source, func(t *testing.T) {
			now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
			config, projection := humanMembershipFixture(&now)
			deadline := now.Add(time.Second)
			switch source {
			case "membership":
				projection.Membership.ValidUntil = deadline
			case "access":
				projection.Access.ValidUntil = deadline
			case "credential":
				projection.Access.CredentialExpiresAt = deadline
			case "token":
				projection.Access.TokenExpiresAt = deadline
			}
			reads := 0
			verifier, err := oauth.NewHumanMembershipResourceVerifier(config, humanMembershipReader(func(context.Context, string) (oauth.HumanMembershipResourceAccessProjection, error) {
				reads++
				if reads > 1 {
					return oauth.HumanMembershipResourceAccessProjection{}, oauth.ErrInvalidResourceToken
				}
				return projection, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			request := oauth.ResourceVerifyRequest{AccessToken: "opaque-human-access", Scope: "identity:read"}
			principal, err := verifier.Verify(context.Background(), request)
			if err != nil || principal.Subject() != projection.Access.UserID || principal.TenantID() != config.Verification.TenantID || principal.OrganizationID() != config.OrganizationID || principal.Resource() != config.Verification.Resource || !principal.ValidUntil().Equal(deadline) || principal.MembershipEvidence() != projection.Membership {
				t.Fatal("original human/member evidence or earliest expiry changed", err)
			}
			copy := principal
			now = deadline.Add(-time.Nanosecond)
			warm, err := verifier.Verify(context.Background(), request)
			if err != nil || !warm.ValidUntil().Equal(deadline) || warm.MembershipEvidence() != projection.Membership || reads != 1 || copy.RequireScope(request.Scope) != nil {
				t.Fatal("warm/copied member decision renewed or lost evidence", err)
			}
			now = deadline
			if copy.RequireScope(request.Scope) == nil {
				t.Fatal("copied principal survived the original exclusive deadline")
			}
			if denied, err := verifier.Verify(context.Background(), request); !errors.Is(err, oauth.ErrInvalidResourceToken) || denied.Subject() != "" {
				t.Fatal("removed member survived expired warm evidence", err)
			}
		})
	}
}

func TestHumanMembershipResourceVerifierDoesNotInferMembershipFromTenant(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	config, projection := humanMembershipFixture(&now)
	config.OrganizationID = ""
	if _, err := oauth.NewHumanMembershipResourceVerifier(config, humanMembershipReader(func(context.Context, string) (oauth.HumanMembershipResourceAccessProjection, error) {
		return projection, nil
	})); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("tenant alone selected an organization membership", err)
	}
}

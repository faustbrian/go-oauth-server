package oauthpostgres

import (
	"errors"
	"slices"
	"testing"
	"time"

	authv3 "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

func amrSession(t *testing.T, method string, edit func(*session.SessionSpec, *session.AuthoritySnapshotSpec)) (session.Session, session.SessionSpec) {
	t.Helper()
	now := time.Date(2026, 12, 27, 2, 0, 0, 0, time.UTC)
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	token, _ := session.NewToken(32)
	digest, _ := token.Digest(key, "tenant")
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	vector := session.AuthoritySnapshotSpec{
		Global: session.AuthorityBinding{ScopeKey: "global", Version: 1}, Tenant: session.AuthorityBinding{ScopeKey: "tenant", Version: 1}, User: session.AuthorityBinding{ScopeKey: "user", Version: 1}, Identifier: session.AuthorityBinding{ScopeKey: "identifier", Version: 1}, Credential: session.AuthorityBinding{ScopeKey: "credential", Version: 1}, SessionFamily: session.AuthorityBinding{ScopeKey: "family", Version: 1}, Session: session.AuthorityBinding{ScopeKey: "session", Version: 1}, Authorization: session.AuthorityBinding{ScopeKey: "authorization", Version: 1},
	}
	purpose := authv3.Purpose("session-issue")
	if method != "" {
		vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 7}}
		purpose = session.PasswordMFAPrimaryPurpose
	}
	spec := session.SessionSpec{SessionID: "session", FamilyID: "family", TenantID: "tenant", UserID: "user", Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Lookup: digest, IssuedAt: now, LastActivityAt: now, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authv3.Proof{ID: "AwMDAwMDAwMDAwMDAwMDAw", Tenant: "tenant", Subject: "user", Method: "password", Assurance: authv3.AssuranceSingleFactor, Purpose: purpose, Audience: "identity-service", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}}
	if edit != nil {
		edit(&spec, &vector)
	}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	if method == "" {
		record, err := session.NewSession(spec)
		if err != nil {
			t.Fatal(err)
		}
		return record, spec
	}
	rememberSpec, err := remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor := session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: "AwMDAwMDAwMDAwMDAwMDAw", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: method, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: rememberSpec, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
	if method == "recovery-code" {
		factor.RecoverySetID, factor.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 2
	}
	mfa, err := session.NewMFAAuthentication(factor)
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFA(spec, mfa)
	if err != nil {
		t.Fatal(err)
	}
	return record, spec
}

func TestSessionAMRNamesOnlyAdmittedSecondFactors(t *testing.T) {
	for method, want := range map[string][]string{
		"":             nil,
		"totp":         {"mfa", "otp", "pwd"},
		"otp":          {"mfa", "otp", "pwd"},
		"security-key": {"hwk", "mfa", "pwd"},
	} {
		record, _ := amrSession(t, method, nil)
		got, err := sessionAMR(record)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("session with factor %q produced amr %v, %v", method, got, err)
		}
	}
	recovery, _ := amrSession(t, "recovery-code", nil)
	if got, err := sessionAMR(recovery); !errors.Is(err, oauth.ErrAccessDenied) || got != nil {
		t.Fatal("recovery-code session produced an ID token method list", got)
	}
}

func TestMFASessionTransitionFencesIssuanceAndRefusesTheRest(t *testing.T) {
	type rule struct{ fence, allowed bool }
	issue, plain, refuse := rule{true, true}, rule{false, true}, rule{false, false}
	want := map[transition]rule{
		createInteraction: issue, approveInteraction: issue, exchangeCode: issue, rotateRefresh: issue, exchangeHumanCode: issue,
		createManagedClient: issue, updateManagedClient: issue, deleteManagedClient: issue, rotateManagedSecret: issue,
		denyInteraction: plain, endSession: plain, revokeAccess: plain, revokeFamily: plain, rejectReplay: plain,
		createWorkload: refuse, deleteConsent: refuse, narrowConsent: refuse, createDevice: refuse, approveDevice: refuse, denyDevice: refuse,
		pollDevice: refuse, exchangeWorkload: refuse, createAPIKeyGrant: refuse, exchangeAPIKeyAccess: refuse,
		prepareSessionAccessProof: refuse, issueSessionAccess: refuse,
	}
	for t0 := createInteraction; t0 <= issueSessionAccess; t0++ {
		expected, ok := want[t0]
		if !ok {
			t.Fatal("transition without an MFA rule", t0)
		}
		if fence, allowed := mfaSessionTransition(t0); fence != expected.fence || allowed != expected.allowed {
			t.Fatal("password/MFA transition rule changed", t0, fence, allowed)
		}
	}
	if _, allowed := mfaSessionTransition(issueSessionAccess + 1); allowed {
		t.Fatal("unknown transition admitted")
	}
	if _, allowed := mfaSessionTransition(0); allowed {
		t.Fatal("zero transition admitted")
	}
}

// A grant from a password/MFA session reaches delegated human-code exchange
// only when its second factor is one the issuer admits; a recovery-code
// session is refused before any Work, while revocation stays reachable.
func TestMFASessionSourceRefusesRecoveryCodeIssuance(t *testing.T) {
	for _, method := range []string{"totp", "otp", "security-key"} {
		admitted, _ := amrSession(t, method, nil)
		for _, t0 := range []transition{exchangeHumanCode, exchangeCode, rotateRefresh, approveInteraction} {
			if fence, err := mfaSessionSource(t0, admitted); err != nil || !fence {
				t.Fatal("admitted second factor was not fenced for issuance", method, t0, err)
			}
		}
		if fence, err := mfaSessionSource(revokeFamily, admitted); err != nil || fence {
			t.Fatal("revocation of an admitted MFA grant changed", method, err)
		}
	}
	recovery, _ := amrSession(t, "recovery-code", nil)
	for _, t0 := range []transition{exchangeHumanCode, exchangeCode, rotateRefresh, approveInteraction, createInteraction} {
		if fence, err := mfaSessionSource(t0, recovery); !errors.As(err, new(identity.ForbiddenError)) || fence {
			t.Fatal("recovery-code session reached an issuing transition", t0, err)
		}
	}
	if fence, err := mfaSessionSource(revokeFamily, recovery); err != nil || fence {
		t.Fatal("revocation from a recovery-code source became unreachable", err)
	}
	for _, t0 := range []transition{pollDevice, approveDevice, createAPIKeyGrant} {
		if _, err := mfaSessionSource(t0, recovery); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("refused transition admitted a password/MFA source", t0, err)
		}
	}
}

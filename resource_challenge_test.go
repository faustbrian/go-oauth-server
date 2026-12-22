package oauthserver_test

import (
	"context"
	"errors"
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
)

// Each verifier failure maps to its exact Bearer challenge, with the RFC 9728
// resource_metadata pointer built from the verifier's own canonical resource.
func TestResourceChallengeMapsFailuresWithResourceMetadata(t *testing.T) {
	verifier, err := protectedResourceVerifier(t, protectedResourcePolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	const metadata = `resource_metadata="https://resource.example/.well-known/oauth-protected-resource"`
	for name, row := range map[string]struct {
		err      error
		demanded string
		want     oauth.ResourceChallenge
	}{
		"missing token": {oauth.ErrMissingResourceToken, "identity:read", oauth.ResourceChallenge{Status: 401, WWWAuthenticate: "Bearer " + metadata}},
		"invalid token": {oauth.ErrInvalidResourceToken, "identity:read", oauth.ResourceChallenge{Status: 401, WWWAuthenticate: "Bearer " + metadata + `, error="invalid_token"`}},
		"insufficient scope": {oauth.ErrInvalidScope, "identity:write", oauth.ResourceChallenge{Status: 403,
			WWWAuthenticate: "Bearer " + metadata + `, error="insufficient_scope", scope="identity:write"`}},
	} {
		got, ok := verifier.ResourceChallenge(row.err, row.demanded)
		if !ok || got != row.want {
			t.Fatal("challenge mapping changed", name, got)
		}
	}
	served, err := verifier.ProtectedResourceMetadata(t.Context(), oauth.ProtectedResourceMetadataRequest{})
	if err != nil || served.Metadata.Resource+oauth.ProtectedResourceMetadataPath != "https://resource.example/.well-known/oauth-protected-resource" {
		t.Fatal("challenge pointer and published document disagree", err)
	}
	for name, failure := range map[string]error{
		"unavailable": oauth.ErrUnavailable, "canceled": context.Canceled, "deadline": context.DeadlineExceeded,
		"invalid request": oauth.ErrInvalidRequest, "nil": nil, "other": errors.New("other"),
	} {
		if got, ok := verifier.ResourceChallenge(failure, "identity:read"); ok || got != (oauth.ResourceChallenge{}) {
			t.Fatal("non-authentication failure produced a challenge", name, got)
		}
	}
	// A demand outside the catalog is the resource's misconfiguration, never a
	// client challenge, whatever the verification error was.
	for _, failure := range []error{oauth.ErrInvalidScope, oauth.ErrInvalidResourceToken, oauth.ErrMissingResourceToken} {
		for _, demanded := range []string{"identity:admin", `admin" injected="x`, ""} {
			if got, ok := verifier.ResourceChallenge(failure, demanded); ok || got != (oauth.ResourceChallenge{}) {
				t.Fatal("out-of-catalog demand produced a challenge", failure, demanded, got)
			}
		}
	}
	var nilVerifier *oauth.ResourceVerifier
	if _, ok := nilVerifier.ResourceChallenge(oauth.ErrInvalidResourceToken, ""); ok {
		t.Fatal("nil verifier produced a challenge")
	}
}

// The session-access verifier publishes no RFC 9728 document, so its
// challenges are plain Bearer without resource_metadata.
func TestResourceChallengeOmitsMetadataForSessionAccess(t *testing.T) {
	private, err := oauth.NewSessionAccessResourceVerifier(protectedResourcePolicy(t), sessionAccessReader(func(context.Context, string) (oauth.ResourceAccessProjection, error) {
		return oauth.ResourceAccessProjection{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	for err, want := range map[error]oauth.ResourceChallenge{
		oauth.ErrMissingResourceToken: {Status: 401, WWWAuthenticate: "Bearer"},
		oauth.ErrInvalidResourceToken: {Status: 401, WWWAuthenticate: `Bearer error="invalid_token"`},
		oauth.ErrInvalidScope:         {Status: 403, WWWAuthenticate: `Bearer error="insufficient_scope", scope="identity:read"`},
	} {
		if got, ok := private.ResourceChallenge(err, "identity:read"); !ok || got != want {
			t.Fatal("session access challenge changed", err, got)
		}
	}
}

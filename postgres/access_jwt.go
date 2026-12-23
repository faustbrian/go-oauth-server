package oauthpostgres

import (
	"context"
	"slices"
	"strings"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

func (s *Store) jwtAccess() bool { return s.accessSigner != nil }

// signAccessJWT wraps the durable opaque access identity in an RFC 9068 JWT.
// jti is that identity, so revocation, refresh-family replay and consent
// withdrawal keep acting on the same durable row. expires must already be a
// whole second.
func (s *Store) signAccessJWT(ctx context.Context, jti string, client oauth.Client, subject string, scopes []string, issued, expires time.Time) (string, error) {
	sorted := slices.Clone(scopes)
	slices.Sort(sorted)
	token, _, err := s.accessSigner.SignAccessJWT(ctx, oauth.AccessJWTClaims{
		Issuer: s.config.Protocol.Issuer, Subject: subject, Audience: []string{s.config.Protocol.Resource}, ClientID: client.ID,
		Scopes: sorted, IssuedAt: issued.Truncate(time.Second), ExpiresAt: expires, JTI: jti,
	})
	if err != nil {
		return "", err
	}
	return token.Reveal()
}

// accessIdentity resolves a presented access credential to its durable opaque
// identity. With JWT access only an at+jwt for this issuer, resource and
// client, unexpired at the store clock, is accepted, and its jti is returned;
// a bare opaque value is refused, because the jti is an identity, not a second
// credential. With opaque access the value must be the opaque token itself.
func (s *Store) accessIdentity(ctx context.Context, wire, clientID string) (string, error) {
	if !s.jwtAccess() {
		if strings.Contains(wire, ".") {
			return "", oauth.ErrInvalidGrant
		}
		return wire, nil
	}
	if !strings.Contains(wire, ".") {
		return "", oauth.ErrInvalidGrant
	}
	verified, err := s.accessSigner.VerifyAccessJWT(ctx, wire)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", oauth.ErrInvalidGrant
	}
	claims := verified.Claims()
	if claims.Issuer != s.config.Protocol.Issuer || !slices.Contains(claims.Audience, s.config.Protocol.Resource) ||
		clientID != "" && claims.ClientID != clientID || !s.now().Before(claims.ExpiresAt) {
		return "", oauth.ErrInvalidGrant
	}
	return claims.JTI, nil
}

// digestFormat selects the digest domain: JWT access identities never share
// the opaque access domain, so a jti can never be presented as an opaque
// bearer, whatever profile a later store selects.
func (s *Store) digestFormat(kind oauth.TokenKind) oauth.AccessFormat {
	if kind == oauth.TokenAccess && s.jwtAccess() {
		return oauth.AccessFormatJWT
	}
	return oauth.AccessFormatOpaque
}

// userInfoDigest is the bearer owner-lookup digest in the profile's domain.
func (s *Store) userInfoDigest(token oauth.Token, key oauth.TokenDigestKey) (oauth.TokenDigest, error) {
	if s.jwtAccess() {
		return token.JWTUserInfoLookupDigest(key, s.config.Protocol.Issuer, s.config.Protocol.Environment)
	}
	return token.UserInfoLookupDigest(key, s.config.Protocol.Issuer, s.config.Protocol.Environment)
}

// accessSubject is the RFC 9068 sub. A grant with no user carries the
// client's namespaced subject. A pairwise client gets the grant's durable
// pairwise subject, never the raw user ID (RFC 9068 section 6), and a pairwise
// grant without its binding is refused rather than falling back.
func accessSubject(client oauth.Client, grant grantRecord) (string, error) {
	if grant.User == "" {
		return oauth.ClientSubject(client.ID), nil
	}
	if !pairwiseClient(client) {
		if grant.Subject != nil {
			return "", oauth.ErrAccessDenied
		}
		return string(grant.User), nil
	}
	_, subject, err := subjectClaims(client, grant)
	if err != nil {
		return "", err
	}
	return subject, nil
}

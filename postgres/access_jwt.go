package oauthpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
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

// accessSubjectFor is the access-token sub of the phase's grant.
func (p *phase) accessSubjectFor(grant grantRecord) (string, error) {
	return p.store.subjectOf(p.client, grant, p.accessSubject)
}

// subjectOf is the externally visible sub of a grant, in JWT access tokens and
// every introspection response, with one convention per grant and never a raw
// user ID:
//   - a workload: its machine identity;
//   - no user (an organization key): the client's namespaced subject;
//   - a user, per AccessSubjectSource: Projected takes exactly the ID token's
//     sub from the composed OIDC extension and refuses a missing projection;
//     Keyed refuses a projection and uses a pairwise client's bound subject or
//     the keyed opaque subject.
//
// A pairwise grant without its binding, or a stray binding on another client,
// is refused rather than falling back, and so is a result equal to the raw
// user ID.
func (s *Store) subjectOf(client oauth.Client, grant grantRecord, projection func(oauth.OIDCClaimsInput) (string, error)) (string, error) {
	if grant.Workload != nil {
		return grant.Workload.ID, nil
	}
	if grant.User == "" {
		return oauth.ClientSubject(client.ID), nil
	}
	registration, bound, err := subjectClaims(client, grant)
	if err != nil {
		return "", err
	}
	var subject string
	switch s.config.AccessSubjectSource {
	case AccessSubjectProjected:
		if projection == nil {
			return "", oauth.ErrUnavailable
		}
		subject, err = projection(oauth.OIDCClaimsInput{Issuer: s.config.Protocol.Issuer, Environment: s.config.Protocol.Environment,
			TenantID: grant.Tenant, UserID: grant.User, ClientID: client.ID, SubjectRegistration: registration, BoundSubject: bound})
		if err != nil {
			return "", oauth.ErrUnavailable
		}
	case AccessSubjectKeyed:
		if projection != nil {
			return "", oauth.ErrUnavailable
		}
		if subject = bound; subject == "" {
			if subject, err = s.keyedSubject(grant); err != nil {
				return "", err
			}
		}
	default:
		return "", oauth.ErrUnavailable
	}
	if subject == "" || subject == string(grant.User) {
		return "", oauth.ErrUnavailable
	}
	return subject, nil
}

// keyedSubject is the opaque per-user sub of an issuer without an OIDC subject
// projection: HMAC-SHA256 under the dedicated, never-rotated AccessSubjectKey
// over the issuer, environment, tenant and user, base64url. Without that key
// nothing is emitted; there is no fallback.
func (s *Store) keyedSubject(grant grantRecord) (string, error) {
	if s.config.AccessSubjectKey == ([32]byte{}) {
		return "", oauth.ErrUnavailable
	}
	mac := hmac.New(sha256.New, s.config.AccessSubjectKey[:])
	for _, value := range []string{"golib-oauth-subject-v1", s.config.Protocol.Issuer.String(), s.config.Protocol.Environment, string(grant.Tenant), string(grant.User)} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		_, _ = mac.Write(length[:])
		_, _ = mac.Write([]byte(value))
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// jwtAccessSubject returns the verified sub of a presented JWT access token,
// so introspection reports exactly the subject the token carries.
func (s *Store) jwtAccessSubject(ctx context.Context, wire string) (string, bool) {
	if !s.jwtAccess() || !strings.Contains(wire, ".") {
		return "", false
	}
	verified, err := s.accessSigner.VerifyAccessJWT(ctx, wire)
	if err != nil {
		return "", false
	}
	return verified.Claims().Subject, true
}

package oauthpostgres

import (
	"context"
	"errors"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

var _ oauth.BearerUserInfoReader = (*Store)(nil)

type bearerUserInfoProfile uint8

const (
	bearerUserInfoDisabled bearerUserInfoProfile = iota
	bearerUserInfoDefault
	bearerUserInfoPairwise
	bearerUserInfoEmail
	bearerUserInfoName
	bearerUserInfoPublic
	bearerUserInfoPublicEmail
	bearerUserInfoPublicName
	bearerUserInfoPhone
	bearerUserInfoPublicPairwise
)

// NewBearerUserInfoStore explicitly selects bearer-only UserInfo for managed
// confidential Basic, default-subject, openid-only human clients. Install
// UserInfoBearerMigrationSource first. Construction performs no IO and changes
// neither Config nor the existing NewStore profile. Existing client-bound
// tokens and retained commands keep their identities; no hashes are backfilled.
// Pool/keyring ownership and concurrent-call obligations match NewStore.
func NewBearerUserInfoStore(pool *database.Pool, c Config, keys *keyring.Provider) (*Store, error) {
	return newBearerUserInfoStore(pool, c, keys, bearerUserInfoDefault)
}

// NewPairwiseBearerUserInfoStore additionally selects managed confidential Basic
// openid-only clients whose pairwise registrations match the trusted policy.
// Install both PairwiseMigrationSource and UserInfoBearerMigrationSource before
// use, and compose the core with the OIDC child that owns the matching subject
// policy. This does not infer a subject or backfill locators for older tokens.
// Construction and resource ownership otherwise match NewBearerUserInfoStore.
func NewPairwiseBearerUserInfoStore(pool *database.Pool, c Config, keys *keyring.Provider) (*Store, error) {
	return newBearerUserInfoStore(pool, c, keys, bearerUserInfoPairwise)
}

// NewEmailBearerUserInfoStore selects default-subject managed confidential
// Basic clients with openid and explicitly configured email. Retained
// openid-only clients still work; narrower grants expose only the subject.
// Install UserInfoBearerMigrationSource and compose the email-enabled OIDC
// child before use. This does not select pairwise clients, reinterpret an old
// token or enable other claims. No locators are backfilled.
func NewEmailBearerUserInfoStore(pool *database.Pool, c Config, keys *keyring.Provider) (*Store, error) {
	return newBearerUserInfoStore(pool, c, keys, bearerUserInfoEmail)
}

// NewProfileBearerUserInfoStore selects default-subject managed confidential
// Basic clients with openid and explicitly configured profile. Install
// UserInfoBearerMigrationSource and compose the profile-enabled OIDC child.
// The existing primary profile schema is required; narrower grants and absent
// names disclose only the subject. No other claims or subject types are added.
func NewProfileBearerUserInfoStore(pool *database.Pool, c Config, keys *keyring.Provider) (*Store, error) {
	return newBearerUserInfoStore(pool, c, keys, bearerUserInfoName)
}

// NewPublicBearerUserInfoStore selects bearer-only UserInfo for managed,
// secretless, default-subject browser clients with only openid. Install
// UserInfoBearerMigrationSource after the public-client and signing history
// before use, and compose the signed OIDC child. Existing tokens are not
// backfilled, and the selection does not admit confidential or static clients.
func NewPublicBearerUserInfoStore(pool *database.Pool, c Config, keys *keyring.Provider) (*Store, error) {
	return newBearerUserInfoStore(pool, c, keys, bearerUserInfoPublic)
}

// NewPublicPairwiseBearerUserInfoStore additionally selects managed secretless
// openid-only clients whose exact pairwise registration is trusted by
// ManagedClients.PublicPairwiseRegistrations. Install the existing public,
// signing, pairwise and UserInfoBearerMigrationSource histories before use and
// compose the OIDC child with its original subject policy. Default-subject
// public clients retain their existing behavior; confidential clients and
// additional claims remain unselected. No locators or subjects are backfilled.
// Construction and resource ownership match NewPublicBearerUserInfoStore.
func NewPublicPairwiseBearerUserInfoStore(pool *database.Pool, c Config, keys *keyring.Provider) (*Store, error) {
	return newBearerUserInfoStore(pool, c, keys, bearerUserInfoPublicPairwise)
}

// NewPublicEmailBearerUserInfoStore selects default-subject managed secretless
// clients with openid and explicitly configured email. Install the same
// UserInfoBearerMigrationSource history and compose the email-enabled OIDC
// child before use. Narrower openid grants disclose only the subject; existing
// selectors, tokens without locators and other client classes are unchanged.
// Construction and resource ownership match NewPublicBearerUserInfoStore.
func NewPublicEmailBearerUserInfoStore(pool *database.Pool, c Config, keys *keyring.Provider) (*Store, error) {
	return newBearerUserInfoStore(pool, c, keys, bearerUserInfoPublicEmail)
}

// NewPublicProfileBearerUserInfoStore selects default-subject managed secretless
// clients with openid and explicitly configured profile. Install the same
// UserInfoBearerMigrationSource history and compose the profile-enabled OIDC
// child with the existing primary profile schema. Narrower grants and absent
// names disclose only the subject; existing selectors and tokens without
// locators are unchanged. Construction and resource ownership match
// NewPublicBearerUserInfoStore.
func NewPublicProfileBearerUserInfoStore(pool *database.Pool, c Config, keys *keyring.Provider) (*Store, error) {
	return newBearerUserInfoStore(pool, c, keys, bearerUserInfoPublicName)
}

func newBearerUserInfoStore(pool *database.Pool, c Config, keys *keyring.Provider, profile bearerUserInfoProfile) (*Store, error) {
	s, err := NewStore(pool, c, keys)
	if err != nil {
		return nil, err
	}
	protocol := s.config.Protocol
	managed := protocol.ManagedClients
	if managed == nil || !protocol.OIDCScopes.Contains("openid") {
		return nil, oauth.ErrInvalidRequest
	}
	switch profile {
	case bearerUserInfoPublic, bearerUserInfoPublicPairwise:
		if !s.config.PublicClients || !managed.PublicOIDC || len(managed.PublicOIDCScopes) != 0 ||
			!slices.Equal(protocol.OIDCScopes.Scopes(), []string{"openid"}) {
			return nil, oauth.ErrInvalidRequest
		}
	case bearerUserInfoPublicEmail, bearerUserInfoPublicName:
		if !s.config.PublicClients || !managed.PublicOIDC ||
			!profile.matchesClaimScopes(protocol.OIDCScopes.Scopes()) || !profile.matchesClaimScopes(managed.PublicOIDCScopes) {
			return nil, oauth.ErrInvalidRequest
		}
	default:
		if !managed.ConfidentialOIDC {
			return nil, oauth.ErrInvalidRequest
		}
	}
	switch profile {
	case bearerUserInfoDefault, bearerUserInfoPublic, bearerUserInfoPublicEmail, bearerUserInfoPublicName:
	case bearerUserInfoPairwise:
		if len(managed.PairwiseRegistrations) == 0 {
			return nil, oauth.ErrInvalidRequest
		}
	case bearerUserInfoPublicPairwise:
		if len(managed.PublicPairwiseRegistrations) == 0 {
			return nil, oauth.ErrInvalidRequest
		}
	case bearerUserInfoEmail, bearerUserInfoName, bearerUserInfoPhone:
		if !profile.matchesClaimScopes(protocol.OIDCScopes.Scopes()) || !profile.matchesClaimScopes(managed.ConfidentialOIDCScopes) || len(managed.PairwiseRegistrations) != 0 {
			return nil, oauth.ErrInvalidRequest
		}
	default:
		return nil, oauth.ErrInvalidRequest
	}
	s.bearerUserInfo = profile
	return s, nil
}

// NewBearerUserInfoService composes NewBearerUserInfoStore with the existing
// native session owner and core protocol. It has the same install-before-enable
// obligation; a signed OIDC child is still composed through the existing API.
func NewBearerUserInfoService(pool *database.Pool, c Config, keys *keyring.Provider) (*oauth.Service, error) {
	store, err := NewBearerUserInfoStore(pool, c, keys)
	if err != nil {
		return nil, err
	}
	return serviceFromStore(pool, store)
}

func (s *Store) bearerUserInfoClient(client oauth.Client) bool {
	policy := s.config.Protocol.ManagedClients
	if s.bearerUserInfo == bearerUserInfoDisabled || policy == nil || !s.managedID(client.ID) ||
		client.Workload != nil || client.DeviceAuthorization {
		return false
	}
	if s.bearerUserInfo == bearerUserInfoPublic || s.bearerUserInfo == bearerUserInfoPublicEmail || s.bearerUserInfo == bearerUserInfoPublicName || s.bearerUserInfo == bearerUserInfoPublicPairwise {
		if !s.config.PublicClients || !policy.PublicClients || !policy.PublicOIDC || !client.Public || client.AuthenticationMethod != "none" {
			return false
		}
		if !slices.Equal(client.Scopes, []string{"openid"}) && !s.bearerUserInfo.matchesClaimScopes(client.Scopes) {
			return false
		}
		if client.SubjectRegistration == nil {
			return true
		}
		return s.bearerUserInfo == bearerUserInfoPublicPairwise && client.SubjectRegistration.SubjectType() == "pairwise" &&
			slices.Contains(policy.PublicPairwiseRegistrations, *client.SubjectRegistration)
	}
	if !policy.ConfidentialOIDC || client.Public || client.AuthenticationMethod != "client_secret_basic" {
		return false
	}
	if s.bearerUserInfo.matchesClaimScopes(client.Scopes) {
		return client.SubjectRegistration == nil
	}
	if !slices.Equal(client.Scopes, []string{"openid"}) {
		return false
	}
	if client.SubjectRegistration == nil {
		return true
	}
	return s.bearerUserInfo == bearerUserInfoPairwise && client.SubjectRegistration.SubjectType() == "pairwise" &&
		slices.Contains(policy.PairwiseRegistrations, *client.SubjectRegistration)
}

func (p bearerUserInfoProfile) matchesClaimScopes(scopes []string) bool {
	switch p {
	case bearerUserInfoEmail, bearerUserInfoPublicEmail:
		return slices.Equal(scopes, []string{"email", "openid"})
	case bearerUserInfoName, bearerUserInfoPublicName:
		return slices.Equal(scopes, []string{"openid", "profile"})
	case bearerUserInfoPhone:
		return slices.Equal(scopes, []string{"openid", "phone"})
	default:
		return false
	}
}

func (s *Store) bearerUserInfoGrant(client oauth.Client, scopes []string) bool {
	if !s.bearerUserInfoClient(client) {
		return false
	}
	return slices.Equal(scopes, []string{"openid"}) ||
		s.bearerUserInfo.matchesClaimScopes(client.Scopes) && s.bearerUserInfo.matchesClaimScopes(scopes)
}

func (p *phase) insertUserInfoBearerLocator(ctx context.Context, w kernel.Work, artifact generatedArtifact) error {
	if !p.store.bearerUserInfoGrant(p.client, p.input.Scopes) || artifact.Kind != oauth.TokenAccess ||
		(p.input.Transition != exchangeCode && p.input.Transition != rotateRefresh) ||
		p.input.Device != nil || p.input.Grant.Workload != nil || p.input.Grant.APIKeySource != nil ||
		p.output.Subject == "" || p.output.SigningKeyID == "" {
		return nil
	}
	token, err := oauth.ParseToken(artifact.Wire)
	if err != nil {
		return identity.UnavailableError{}
	}
	digest, err := p.store.userInfoDigest(token, p.store.active)
	if err != nil {
		return identity.UnavailableError{}
	}
	// This is the original issuance Work: a missing table, collision or failed
	// required effect rolls back both the access artifact and its locator.
	n, err := w.Exec(ctx, `INSERT INTO `+p.store.schema+`.userinfo_bearer_locators(digest_version,digest,artifact_id) VALUES($1,$2,$3)`, int64(digest.KeyVersion), digest.Sum[:], artifact.ID)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

// UserInfoByBearer uses at most four retained-key primary-index probes to locate
// one exact access artifact's owner, then repeats the existing client-bound
// authority reads. The locator grants nothing and is never positively cached.
// Missing/ambiguous/non-access/unsupported results deny; unavailable primary
// state fails closed. Neither lookup nor authority checks renew the original
// twenty-second evidence window or the caller's shorter context deadline.
func (s *Store) UserInfoByBearer(ctx context.Context, request oauth.UserInfoBearerRequest) (out oauth.OIDCClaimsInput, err error) {
	defer func() {
		if recover() != nil {
			out, err = oauth.OIDCClaimsInput{}, oauth.ErrUnavailable
		}
	}()
	ctx, stop, err := s.bounded(ctx)
	if err != nil {
		return out, err
	}
	defer stop()
	if s.bearerUserInfo == bearerUserInfoDisabled {
		return out, oauth.ErrAccessDenied
	}
	start := s.now()
	ctx, stopEvidence := context.WithTimeout(ctx, 20*time.Second)
	defer stopEvidence()
	presented, err := s.accessIdentity(ctx, request.AccessToken, "")
	if err != nil {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		return out, oauth.ErrAccessDenied
	}
	token, err := oauth.ParseToken(presented)
	if err != nil {
		return out, oauth.ErrAccessDenied
	}
	var locatedID, clientID string
	for _, key := range s.config.TokenKeys {
		digest, err := s.userInfoDigest(token, key)
		if err != nil {
			return out, oauth.ErrAccessDenied
		}
		var artifactID, ownerID string
		var kind int16
		err = s.pool.Raw().QueryRow(ctx, `SELECT a.artifact_id,a.client_id,a.kind FROM `+s.schema+`.userinfo_bearer_locators l JOIN `+s.schema+`.artifacts a ON a.artifact_id=l.artifact_id WHERE l.digest_version=$1 AND l.digest=$2`, int64(digest.KeyVersion), digest.Sum[:]).Scan(&artifactID, &ownerID, &kind)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return out, publicError(ctx, err, oauth.ErrAccessDenied)
		}
		if locatedID != "" || kind != int16(oauth.TokenAccess) || !boundedText(artifactID, 128) || !boundedText(ownerID, 128) {
			return out, oauth.ErrAccessDenied
		}
		locatedID, clientID = artifactID, ownerID
	}
	if locatedID == "" {
		return out, oauth.ErrAccessDenied
	}
	client, err := s.CurrentClient(ctx, clientID)
	if err != nil {
		return out, publicError(ctx, err, oauth.ErrAccessDenied)
	}
	if !s.bearerUserInfoClient(client) {
		return out, oauth.ErrAccessDenied
	}
	return s.userInfo(ctx, oauth.UserInfoCommand{Client: client, Request: oauth.UserInfoRequest{ClientID: client.ID, AccessToken: request.AccessToken}}, start, locatedID)
}

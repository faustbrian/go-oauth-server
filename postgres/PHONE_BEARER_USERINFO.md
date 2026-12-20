# Selected confidential phone bearer UserInfo

`NewPhoneBearerUserInfoStore(pool, config, keys)` adds the exact `openid phone`
managed confidential Basic profile to the existing native bearer UserInfo
implementation. Declare the same OIDC catalog and confidential scope ceiling,
then compose the child with `oidc.Config.PhoneUserInfo=true`. Pool and keyring
remain caller-owned. Install the existing `UserInfoBearerMigrationSource` and
ordinary issuer/signing history before enabling traffic; no new migrations or
locators for pre-existing tokens are introduced.

The selector retains ordinary openid-only clients/grants. It does not admit
public, pairwise, workload, device or unrelated claim profiles. Native grant,
consent, client, identifier and signing authority fences remain unchanged.
The existing child emits only verified native phone custody on consented
UserInfo; ID tokens stay minimized. A narrower openid refresh drops the phone
claims and revoked authority returns no claims.

The Reference consumer selects this through
`ComposeStoresWithOAuthConfidentialOIDCPhone`. It independently verifies the ID
token and compares the UserInfo subject; neither the number nor a Boolean sent
by an application can establish phone possession.

# Confidential refresh downscoping

This native consumer uses the existing authorization-code/S256 and rotating
refresh profile. It introduces no grant, endpoint, configuration flag or schema.
The selected client is a configured confidential `client_secret_basic` browser
client; its platform owner, authenticated human and Basic caller are distinct.

Obtain code and refresh custody through genuine password-session admission and
explicit consent. A client initially approved for `identity:read identity:write`
can request the strict subset `identity:read` with the existing public
`Service.Token` request:

```go
request := oauth.TokenRequest{
    GrantType: oauth.RefreshTokenGrant,
    ClientID: client.ID,
    ClientAuthentication: basic,
    RefreshToken: originalRefresh,
    Resource: client.Resource,
    Scopes: []string{"identity:read"},
    Network: trustedNetwork,
}
result, err := service.Token(ctx, request)
```

Only a fresh known committed result returns access and successor-refresh
custody. Reveal each once and keep the successor in the client's credential
custody. Do not retry a spent refresh to recover a response: original-command
recovery is metadata-only, while credential reuse revokes its original family.

Subsequent refreshes that omit `Scopes` inherit the immediate refresh's narrowed
authority, not the original consent's broader ceiling. Reconstructing the native
service or using an independent `golang.org/x/oauth2` `TokenSource` does not
restore removed scopes, change the human owner, change the resource, or extend
the original grant lifetime. A rejected scope expansion, foreign resource or
missing Basic credential returns no token and does not consume the live parent.

The native acceptance test
`TestNativeConfidentialDownscopedRefreshIndependentConsumer` exercises the
public native owners against real PostgreSQL, the existing independent
`golang.org/x/oauth2` consumer, and actual opaque resource verification. It checks
persisted parent, tenant, human actor and audience, then confirms that correct
parent reuse withdraws the independently refreshed successor but leaves a
separate original family usable. Its in-process transport is test plumbing,
not an HTTP/reference endpoint or a full OAuth conformance claim.

With the task-owned PG18 fixture variables from [the native fixture
instructions](README.md#verification-and-ownership), run from this module:

```sh
go test -p=1 -tags=integration,oauthflow \
  -run '^TestNativeConfidentialDownscopedRefreshIndependentConsumer$' .
```

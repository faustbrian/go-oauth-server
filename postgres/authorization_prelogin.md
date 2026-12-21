# Selected OAuth authorization before login

`NewAuthorizationPreloginStore(pool, config, envelopeKeys, selection)` explicitly
selects the original session-owned OAuth pre-auth profile for managed browser
clients. Ordinary `NewStore` remains unselected, and ordinary `Authorize` retains
its login-required behavior. `AuthorizationPreloginConfigured` is a no-I/O startup
predicate, not a database installation or health check.

For the existing minimal managed public OIDC issuer, select
`NewPublicBearerUserInfoAuthorizationPreloginStore` instead. It composes the
original public bearer UserInfo profile before adding the same selected
pre-auth owner, retaining its locator and current client/source/consent fences.
It neither replaces UserInfo with session authentication nor backfills locators.

The selection supplies a trusted service actor, 1..4 dedicated retained flow-cookie
lookup keys and one active key version. Never reuse a version for different key
material. Retain every outstanding flow's key and the original coordinator,
policy, envelope and signing custody. Construction freezes caller-owned key slices
without database access, authorization callbacks or credential generation.

Compose the returned store with the existing native password `SessionService`,
the root `oauth.NewService` and its existing `SigningService`. Then explicitly
construct `oauth.NewAuthorizationPreloginService(core, signing)`. The signer must
cover the original five-minute lifetime and use this primary signing-key lifecycle.
Apply any selected OIDC composition to the same core before this final step.

## Original owners and lifetime

`BeginAuthorizationPrelogin` validates the current managed human registration and
the complete code/S256 request, then uses the existing selected session issuer,
issuance coordinator, audit, lifecycle and commit-gated cookie custody. Only the
root signs the purpose-separated context after a fresh known commitment. There
is no additional signer, session issuer, transaction journal or replay cache.

The original session profile fixes five minutes and uses the distinct
`__Host-identity_oauth_authorization_flow` cookie. Ordinary password pre-auth
issuance cannot overwrite that separate cookie. The context's whole-second
deadline rounds down inside the immutable original flow deadline. Neither login,
display, preparation, lock waiting nor retry renews it.

`CheckAuthorizationPrelogin` verifies sealed context/cookie custody, exact current
client/version/request and an uncached native issued-state/expiry observation.
That read is display only and may race later consumption. The root returns only
its client-ID display allowlist. It is not protected admission or a reusable
authorization token.

After real password login, `AuthorizeFromPrelogin` retains the exact signed
request and the existing password-session/current-client/OIDC checks. It requires
issuer origin and genuine session synchronizer custody. In the original OAuth
authorize Work, the selected session owner locks the original issued flow,
reserves it before the existing interaction mutation and consumes it afterward.
The live Work supplies command, fingerprint and generation. Its record ID is the
original authorize command ID; the browser flow ID is bound separately.

Current signing-key, client, source-session and synchronizer checks remain in
that transaction. Final checks conserve both the original context deadline and
the verification read's earlier budget. The consent continuation cannot outlive
the original context. Every failure aborts both flow consumption and OAuth effects;
audit and lifecycle failures cannot separate them.

## Compatibility, installation and recovery

Use the published session root selected issuer and native schema-4
issue/observe/read/require/reserve/finalize owners. Install existing session
pre-auth issuance and OAuth signing histories, and retire schema-unaware readers
before enabling the selection. This profile adds no table or migration. The
unselected schema-1 OAuth preparation bytes and ordinary session record profiles
remain unchanged; the optional selected metadata participates in the existing
encrypted input commitment only when present.

Credential-bearing context, flow cookie, browser and CSRF values remain borrowed
invocation custody. Encrypted preparation retains only original flow/signing-key,
deadline and cookie-commitment metadata, never raw cookies, contexts or CSRF.
Do not log any of these values or expose stable commitments as credentials.

The original coordinator's outcome-only `Recover` authenticates retained selected
preparation and current original browser/client scope. It does not redeliver a
continuation, infer rollback from a flow read, renew admission or perform a second
consumption. Keep the explicit selection and all retained keys for that recovery.

Silent and account-set interactions are not selected here. HTTP and Reference
exposure require their own explicit composition; constructing this native store
does not enable a route or change discovery.

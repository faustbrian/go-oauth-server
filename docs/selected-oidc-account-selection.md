# Bounded native OIDC account selection

This selects standalone `prompt=select_account` for ordinary verified-password
browser accounts and default subjects (`SubjectRegistration=nil`). It is one
finite W2 product profile, not full OIDC/W2 or release qualification. Pairwise
selection, `select_account` with `max_age`, and selection combined with other
prompts remain required product work and explicitly fail closed. Existing
scalar, silent and combined login/consent profiles remain independent.

## Composition and custody

Compose the actual native `session/postgres.AccountSetExecutor` on the same
primary, origin, audience and ordinary session profile as the issuer. Install
its existing account-set/effect history and the existing request-key,
coordinator, audit, outbox, OAuth/consent/signing histories. This profile adds no
table, migration, account/session authority, provider driver or UI.

Select `postgres.NewAccountSelectionStore`, or
`NewPublicAccountSelectionBearerUserInfoStore` for the managed public issuer.
Compose the established core and OIDC child. `AuthorizeRequest.AccountSelection`
borrows the original authenticated container cookie and server-resolved scope.
The ordinary current cookie remains original actor A. Initial authorization
returns only `AccountSelectionRequired` and the original one-use continuation.

`ContinueRequest.AccountSelection` supplies a target session locator, its actual
independent ordinary slot cookie and its own synchronizer, alongside original
A's cookie/synchronizer and explicit approval. It accepts no user ID, source
receipt, command override or caller-owned idempotency key. A locator cannot
authenticate a target. Both members must still belong to the exact original
tenant, container, origin, audience and unchanged captured set.

The original continuation payload retains an authenticated secret-envelope
ciphertext, bound to original command, configuration, client and full protocol
request. Its plaintext contains only a server-generated selection key and
original container/session metadata, never raw member cookies or synchronizers.
No selection key is copied into issued code/access/refresh payloads.

The session owner invokes its existing authoritative `SelectActive` under that
original-flow server key. Only an actual committed result can produce the
opaque handoff. The original OAuth Work then rechecks both live member
credential/authorization/session/CSRF fences, selected container, original and
selection command journals, and native selection effect. Original A remains
the actor; selected B becomes the subject under the separate exact
`identity.oauth-server.continue.account-selection-v1` schema. Ordinary same-human
consent and `OAuthContinuationHandoff` are unchanged.

Only the still-pending original grant can adopt B, create B's explicit consent
and consume the original continuation for one code in that same Work. Client,
redirect, state, nonce, S256 challenge, scopes and original deadlines remain
bound. Selection neither reauthenticates nor creates/replaces a session;
signed `auth_time` comes from B's actual original password proof.

## Ambiguity and changed custody

Selection and OAuth approval are two existing native commands, not a distributed
transaction. A source acknowledgement loss returns unavailable, with no OAuth
commit claim or material. Retain the same original continuation and choice;
retry resolves only its existing server-owned source key before OAuth Work.
An independently changed selection or withdrawn member authority denies grant
adoption. A source selection may remain committed when later OAuth approval
fails; there is no invented rollback or compensating session authority.

Lost OAuth COMMIT acknowledgement reveals no code. Native `Recover` uses the
original continuation, current original A cookie and independent selected B
cookie (`RecoveryRequest.AccountSelectionSession`) to authenticate original
encrypted preparation and return historical metadata only. It never reruns
selection or redelivers code. Missing/foreign/stale custody denies, and a spent
continuation cannot create another authentication loop or code.

## HTTP and Reference

`PublicAuthorizationOptions.AccountSelection` reuses the already selected
account-set bootstrap codec/audience. GET `/oauth2/authorize` reads the exact
original account-set and ordinary host cookies. POST `/oauth2/continue` retains
the ordinary host cookie, issuer Origin and `X-CSRF-Token`, adding closed JSON
`selection_slot` (1..8), `selection_session_id`, the existing named slot cookie
and independent `X-Account-Set-Target-CSRF`. It adds no route or wire receipt.
Initial JSON is `account_selection_required` with continuation and expiry;
known approval uses the existing empty guarded RP redirect. No member cookie is
minted or redelivered. The native container's active account changes to B; the
original ordinary cookie remains A's unchanged credential.

`reference.ComposeStoresWithOAuthPublicOIDCAccountSelection` selects that
managed public profile with the existing account-set owner. Its browser argument
can independently retain the supported fresh/silent options. Native composition
does not require OAuth HTTP routes; HTTP selection requires the existing
bootstrap and enrollment profile. Discovery/JWKS, signing, public token method,
UserInfo and refresh/revocation keep their existing owners.

The finite native/HTTPS consumers use genuine distinct users and cookies,
committed native selection, missing/foreign/stale/changed custody and replay
denials, both source/OAuth acknowledgement loss, and an independent RP's
discovery/signature/audience/nonce/state/S256/auth_time/UserInfo verification.
They do not establish deferred pairwise/maximum-age profiles, external providers,
performance, W3 or full-unit qualification.

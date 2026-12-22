# Native OAuth PostgreSQL adapter

Experimental persistence and public service composition for the
[selected authorization-code profile](../docs/selected-profile.md).

## Optional staged portable consent export

Construct `NewConsentPrivacyExportContributor(ConsentPrivacyExportConfig{Schema:
"oauth_store", MaximumDuration: time.Second})` and register it with the identity
owner's existing staged privacy-export composition as `oauth-server`. This
constructor performs no IO, enables no endpoint and grants no request, worker or
download authority. Borrowed Work remains serial and belongs to the original
request transaction; independent invocations may share the contributor.

This profile requires the actual forward `ConsentMigrationSource` and
`ConsentExpiryMigrationSource` history on that schema. It does not change default
OAuth construction or bootstrap. A base-only schema without `expires_at` is
unsupported and fails closed, never falling back to an expiry-free projection.
Apply the identity owner's lifecycle-position migration and enable
`Coordinator.TrackLifecyclePositions` on every native OAuth writer and every
other writer participating in the selected subject lifecycle before selecting
capture. This includes browser approval, explicit reconfirmation, optional device
approval, scope narrowing and revocation. Mixed/untracked writers and direct SQL
mutations invalidate the cut; enabling tracking only on the export request does
not qualify historical untracked activity.

Capture uses the original locked tenant/user partition and exact positive
lifecycle checkpoint. It includes every retained consent, including revoked or
expired rows and clients no longer selected by the current issuer. Portable
`consents` contain only `id`, `client_id`, canonical `scopes`, `created_at` and
actual optional `expires_at`. Here `created_at` maps the stored `granted_at`:
explicit reconfirmation replaces this time; it is not the first-ever approval
date or a consent history. Historical NULL expiry is omitted without implying
perpetual approval. Tokens, grants, secrets, fingerprints, actors and credentials
are neither read nor exported.

The original subject/client primary key bounds the indexed read to 256 rows.
One row is reserved for overflow detection: up to 255 complete retained consents
are supported, and larger partitions fail without truncation. Only a verified
complete result is sorted in Go by opaque consent ID for the canonical renderer;
no unbounded SQL sort or pagination pretends to establish the cut. Native scope
JSON is bounded before transfer and validated against the core consent syntax
and scope budget. Exact epoch microseconds avoid DateStyle/timezone dependence;
timestamps outside portable UTC years 1..9999 fail. Canonical bytes are staged in
bounded chunks, preserving scope tokens whose JSON escaping exceeds one chunk.
The shared request byte budget still applies. Exact empty partitions alone are
`not-applicable`; read, validation, checkpoint, staging and cancellation failures
never publish partial data or substitute absence.

## Optional bounded human resource decisions

Use the existing `NewResourceVerifier(pool, config, keys, policy)` constructor
with `policy.Cache = oauth.ResourceCachePolicy{Capacity: 256,
ClockUncertainty: time.Second, DecisionRaceBudget: time.Second}` to opt in.
The zero value retains current primary authority reads on every request. The
positive clock/race bounds plus `policy.MaximumDuration` must fit ten seconds;
choose them from the deployment's actual bounded assumptions, not request input.
Each verifier owns up to the selected capacity (maximum 4096) of exact
credential/scope decisions, keyed with its own ephemeral HMAC namespace; it
retains no opaque token bytes and creates no pool, goroutine, service or schema.

Only an already validated human opaque-access decision is reusable, including
the selected genuine human code-access descendants. Its original earliest
read-start, twenty-second maximum and token/credential expiry clips never move
on a hit, copy or insertion. Warm calls perform no primary lookup. Revocation
and blocking may remain invisible only until that original deadline, even if
every invalidation event is lost; expired/missing evidence requires a bounded
primary read and refresh failure denies. No stale fallback, issuance or lineage
authority is added. Workload, JWT and legacy projections are not selected;
the separate organization constructor can opt into its own cache below.

## Optional organization API-key exchange

The separate [modern organization profile](../docs/organization-api-key-exchange.md)
uses actual native organization/key/current Work owners and a fixed server-owned
tenant/organization/source selector. Compose `OrganizationAPIKeyExchangeConfig`
with `NewOrganizationAPIKeyExchangeStore` / `NewOrganizationAPIKeyExchangeService`;
leave old `Config.APIKeyExchange` nil. Existing USER constructors and public
configuration shapes stay unchanged. The source must be the real native
`NewOrganizationService`, with exact issuer/environment/audience and modern
uncached unlimited-quota configuration on this primary.

Install all four forward `OrganizationAPIKeyExchangeMigrationSource` steps after
the seven API-key history steps before selection/client bootstrap. Tagged-owner
checks expand and validate separately under short lock waits, with no row
rewrite/backfill or destructive Down. Both new checks must be validated and
`user_id` nullable before bootstrap can succeed. Populated USER/optional workload
shapes remain valid; shared schema alone enables no capability or device
dependency. Route organization traffic only to aware instances; the caller owns
schema-before-profile sequencing and bounded migration contexts.

Use `NewOrganizationResourceVerifier` for actual opaque organization access,
not RFC7662 Active or USER `NewResourceVerifier`. The typed principal exposes the
actual organization owner, API-key actor and separate configured Basic caller,
tenant, resource and root/parent lineage. Its original scope/read-start/deadline
cannot be renewed by a copy. Creator membership removal denies human management
without revoking the integration; current organization/key/parent withdrawal
denies resource use, introspection and new descendants. Introspection omits `sub`.
Exact Basic/original-handle recovery returns historical metadata even after
withdrawal, never a credential, principal or new authority.

For retryable ingress, enable the existing native request-key custody and use
`ExchangeModernOrganizationAPIKeyAccessKeyed` with the same operation key,
caller and request after an uncertain result. The request-key commitment also
binds the selected organization. The committed original is reported without
issuing another credential or falling back to the USER profile. Readiness can
check the configured client through `CheckModernOrganizationAPIKeyExchangeClient`.

For this verifier, explicitly set `policy.Verification.Cache` to the same
bounded policy above. Zero keeps strict reads. Warm positive decisions can
retain the same organization, key, caller, scope and lineage only until their
earliest original deadline. They do not consult PostgreSQL; an expired decision
must refresh against actual current authority or deny. Creator membership
removal is not withdrawal of the independent integration credential.

## Optional USER API-key exchange

Select the [finite API-key profile](../docs/api-key-exchange.md) with the real
native API-key Service on the same primary database and one trusted modern or
explicit verify-only legacy, uncached unlimited-quota configuration.
Issuer, environment and source audience
must exactly match OAuth; the USER owner, key actor and Basic caller remain
distinct. Install all seven `APIKeyExchangeMigrationSource` successor steps
before source/client bootstrap and runtime opt-in. Plain OAuth history suffices;
workload/device capabilities are not mandatory or implicitly enabled.

For the keyed modern USER entry point, install and retain the existing kernel
request-key history and namespace. Authorize the configured Basic client as
`SubjectServiceAccount` for `identity.oauth-server.token` on the same-named
`identity.request-admission` resource in the selected tenant. This authorizes
original-command correlation only. Issuance remains independently authorized
as the actual key actor on its USER owner. Same-key retries reconcile the
original native command; committed history does not re-reveal an access token.

Use `NewUserAPIKeyResourceVerifier(pool, config, keys, policy)` to authorize
actual opaque access from that modern USER source and its access descendants.
It uses the existing `ResourceVerificationConfig` for one trusted tenant,
Basic client/version, issuer/environment, resource and scope catalog. It reads
the actual persisted access token, current key/USER/client authority and bounded
root/parent chain, repeating the native fences before returning a typed owner,
key actor, caller and lineage. No session/consent substitution is made; the
ordinary human and organization constructors remain separate. Legacy and JWT
resource verification are not selected by this constructor.

Use the separate `NewLegacyUserAPIKeyResourceVerifier(pool, config, keys, policy)`
with the explicitly selected legacy exchange configuration below for opaque
access derived from imported bare SHA-256 USER keys. Root policy and the actual
native verify-only source must agree; a modern source is rejected rather than
used as a fallback. The same current key/USER/Basic caller and bounded lineage
reader is reused. An originally absent source expiry remains absent only when
its owning legacy configuration permits it; actual finite OAuth expiry and
the earliest original twenty-second evidence deadline still bound authority.
The modern constructor continues rejecting legacy selection and missing
credential expiry.

Zero `policy.Cache` performs strict reads. Explicit bounded reuse follows the
same `ResourceCachePolicy` above, with a separate verifier-owned namespace.
Copies and hits cannot move the earliest original native observation cutoff or
token/key expiry, including explicit legacy selection with no credential expiry.
Missing/expired evidence requires a bounded native refresh;
root/parent revocation or USER blocking denies, and outages never use stale
authority. The constructor adds no history, worker or bootstrap effect.

Modern remains the default. Set root `APIKeyExchangePolicy.LegacySHA256` only
with the exact native verify-only legacy configuration; mismatched policy/source
algorithms fail construction. Parse selected historical forms through the
additive `oauth.ParseAPIKeyExchangeForm`; existing generic/default modern parsing
is unchanged. The configured algorithm, never a token prefix, chooses the real
`AtomicVerificationRequest.Secret` or `LegacySecret` owner. Existing bare bytes
remain unchanged within the legacy parser's 1..4096-byte bound.

With existing native request-key history and configured Basic client admission,
the legacy USER store also supports `ExchangeLegacyUserAPIKeyAccessKeyed`.
Supply the original operation key and request; the canonical key retains one
issuance and exact retries return only its durability metadata. Bare key
bytes remain unchanged, while opaque descendants retain their existing bounds.
This selection adds no migration or HTTP handler.

Install the source owner's existing legacy migration and initialize its selected
legacy configuration before authorized digest-only import or OAuth bootstrap.
Imported USER IDs/ownership, restrictions, versions, expiry/tombstones and
replacement lineage remain original; import is not key issuance, and retries
cannot revive revocation. The borrowed key service retains modern configuration
for all new issuance and modern successors. No raw source key is stored by OAuth.
Explicit `AllowLegacyNoExpiry` retains actual absent credential expiry, but new
OAuth access remains bounded by configured TTL/five minutes and each descendant
by its real parent. Original source freshness and metadata-only recovery do not
renew or reconstruct a credential. This selection adds no SQL or schema change;
the existing API-key lineage history is reused.

First access retains its real key root without fake OAuth/session ancestry;
later access points to real OAuth parents. Current source Work fences and native
introspection enforce root withdrawal, non-expanding scopes and bounded original
freshness. Initial unknown recovery uses the original nonsecret verification
handle with real Basic custody and the existing source/coordinator owners,
never a raw retained key, renewed principal, credential redelivery or new journal.

## Optional managed workload clients

The existing native `NewService` can register a confidential machine through
`ClientCreate`, rotate its Basic secret through `ClientRotateSecret`, and
terminally withdraw it through `ClientDelete`. Set
`Protocol.ManagedClients.Workloads` to an exact bounded allowlist built with
`oauth.NewWorkload`. Each binding must use the management tenant, a trusted
service-account ID and its access lifetime. Set `WorkloadAuthority` to the
existing directory and public authorization namespaces and initialize actual
service-account authority through those owners. OAuth creates no human,
service account or substitute authority to make a token request succeed.

Install the existing `WorkloadMigrationSource` exactly once in the forward
OAuth history before selecting machines; an already installed static-workload
history is reused. Preserve installed migration bytes and apply only a new
successor after the current client/consent and optional rotation/update history.
Retire all unaware serving binaries before enabling the allowlist. No registry
rewrite is required: web registrations retain their omitted workload encoding,
while machine registrations store an explicit scalar binding, not opaque JSON
serialization of the public `Workload`. Human grant and prepared-command
identities stay unchanged when this additional profile is enabled.

Creation borrows a genuine fresh password-manager session, its same-browser
CSRF token, exact platform/tenant and original request key. Set the request's
`Workload` to an exact allowlist binding and omit redirects, public/device/OIDC
metadata, client ID and version. A fresh known commitment reveals one Basic
secret; retry, restart recovery and unknown outcomes return metadata only.
The original secret can issue access-only `client_credentials` tokens after
restart, and the owning client can introspect/revoke them. Client deletion
withdraws subsequent issuance and token use without an unbounded grant sweep.
The original matched-secret snapshot fences protected work and delivery within
twenty seconds even without selecting secret rotation or its migration.

Select `ClientSecretRotation` only after installing the existing
`ClientRotationMigrationSource` history. Rotation uses the same fresh human
manager/CSRF/platform authorization, plus original directory and service-account
epochs checked under protected Work. It preserves the exact workload binding
and accepts no replacement machine metadata. The existing overlap policy is
unchanged: zero retires the predecessor immediately; a microsecond-precise
duration up to 24 hours permits only the immediate predecessor until its
original exclusive expiry. Every rotation advances the client version, so
previously issued machine access is invalid even during secret overlap; either
live secret can issue new current-version access. A second rotation removes
the older predecessor. Fresh known commitment reveals one successor; exact
retries and lost-COMMIT recovery return only original metadata, never a secret.
Missing, denied or unavailable authority fails closed without rotating state.

Authorized private `ClientGet`/`ClientList` include selected machine metadata
alongside retained human clients; compositions without workload selection keep
their human-only view. Public reads and machine metadata replacement remain
unselected, even when human metadata update is enabled. This profile does not
select standard token exchange; the independent
global exchange profile and its real authority remain separate requirements.
Native managed exchange is not qualified by this registration consumer.
The [managed rotation consumer](workload_rotation_integration_test.go) composes
real creation, issuance, rotation, bounded overlap/expiry, epoch withdrawal,
atomic required effects and original metadata-only recovery.

## Optional current profile-name UserInfo

Select native `Config.ProfileUserInfo=&ProfileUserInfoConfig{...}` with the exact
existing identity owner's immutable `AttributeSchemas` and `ProfileSchema`.
Both that source and the protocol's `profile` scope must be selected together.
The same primary pool and existing public `identity/postgres.GetProfile` owner
are used; no name callback, raw identity-table reader or migration is introduced.
Use matching published root/child/native versions, installed identity profile
history and a schema compatible with actual stored attributes before enabling.
Reserved profile names cannot masquerade as custom fields; schema definitions
are neither guessed nor rewritten during reads.

Enable child `oidc.Config.ProfileUserInfo`, allow `openid`/`profile` for the human
client and obtain real consent through the existing code/S256 flow. Only current
optional display `name` is projected in UserInfo. A committed native
`ProfileService.ProfileUpdate` is visible on the next authorized call using the
same grant/token; image, custom attributes and other profile claims are omitted.
ID tokens remain minimized and RPs must independently verify them and equal
UserInfo `sub`. Openid-only consent never discloses a name.

The source validates the full immutable stored document before selecting name.
Two consistent aggregate snapshots and repeated original current-authority,
grant/client/consent/subject/key fences deny mixed profile versions and late
withdrawal. Cancellation, unavailable/mismatched source and original exclusive
deadline failures return no partial claims. The earliest original token/grant/
session/credential/read-start+20s ceiling never refreshes. Existing default,
email, phone, pairwise and approved-grant browser-logout behavior is retained.
See the [selected name profile](../docs/selected-oidc-profile.md#optional-consented-profile-name-userinfo).

## Optional human code-access delegation

Select the separate [human code-access exchange profile](../docs/human-code-exchange.md)
only with real consent management, the final forward
`HumanCodeExchangeMigrationSource` and explicit source-bound native client
bootstrap. `BootstrapHumanCodeExchangeClient` and
`HumanCodeExchangeClientAuthority` derive actual tenant/registration scope from
a genuine S256-derived root and owning Basic credentials, never a caller's
asserted epoch. The public authorization owner remains the sole lifecycle owner.
Turning selection off denies derived tokens without altering ordinary roots.

The additional `HumanCodeExchangePolicy.AllowRefreshIssuedAccess` flag admits
opaque access from native human refresh rotation, never refresh bearers. Its
zero value retains code-only exchange. Replace all old writers before enabling;
the first selected rotation must still descend directly from genuine S256 code
redemption. Subsequent rotations retain fixed-size original issuance proof,
without traversing arbitrary refresh history or reviving expired consumed
refresh authority. No additional migration is needed; unproven preactivation
refresh histories require reauthorization. See the linked profile for withdrawal
and original-lineage freshness semantics.


## Optional platform-owned public client management

The same genuine platform-manager, owner/tenant, session, origin/CSRF and keyed
management authority can create public human-web clients with `Public=true`.
Select both native `Config.PublicClients` and
`Config.Protocol.ManagedClients.PublicClients`; mismatched activation denies
construction. Append `ClientPublicMigrationSource` at a new version after the
installed client history (including any selected rotation/update histories).
Stop issuance, install this forward history, and replace every accepting
instance with a public-aware version before enabling either flag. Never rewrite
installed history or roll back to unaware binaries after public rows exist.
Unchanged confidential-only deployments require neither the history nor flags.
Plan a read/write-blocking maintenance window: the single `ALTER TABLE` validates
existing rows under `ACCESS EXCLUSIVE`. Bound lock acquisition and execution
with `lock_timeout`/`statement_timeout` or equivalent operator command deadlines.
Complete schema installation and the public-aware rollout before enabling flags.
See [PostgreSQL18 ALTER TABLE](https://www.postgresql.org/docs/18/sql-altertable.html).

Public registrations persist `Public=true`, method `none`, and a NULL secret
digest. No public secret is generated, encrypted, stored or revealed, including
unknown results and original retries/recovery. Public clients use the existing
explicit consent/S256 code, refresh and client-bound revocation flow without
Basic credentials; supplied Basic credentials deny. Fresh get/list and protocol
services read the current native registration, not a creation-response cache.
Deletion accepts the discovered ID/version with the ordinary closed delete
request (`Public` omitted/false); it withdraws descendants under existing client
fences. Public secret rotation remains unselected and denies; public OAuth-only
metadata replacement additionally requires the existing update history/selection
described below. `Public=false` confidential creation and rotation are unchanged.

The forward schema preserves existing confidential metadata/digests and denies
public rows carrying a secret. Activation does not change the original native
configuration/management-policy identity for unchanged confidential commands;
the class is bound separately in each create intent and encrypted registration.
Old confidential grant and metadata-only recovery custody therefore remains
original, while using one request key for another class conflicts.

This OAuth-only selection adds no RFC7591 registration, OIDC/device management,
HTTP, organization delegation or token exchange. Minimal managed OIDC requires
the separate selection below.

## Optional native RFC7591 public registration

Select the root [finite registration profile](../docs/selected-profile.md#optional-native-rfc7591-public-registration)
in `Config.Protocol.ManagedClients.DynamicRegistration`, alongside both existing
public-client flags. The same immutable platform owner and management tenant own
every resulting client. Applications configure policy and startup custody, not
domain stores or a replacement authority. Session/CSRF remain mandatory for
human `ClientCreate`/`ClientDelete`; they do not authenticate registration.

Append `ClientRegistrationMigrationSource` at a new version after the complete
installed managed/public-client history and any selected rotation/update
histories. Install the schema before enabling registration. The additive table
does not rewrite client rows or installed migration bytes. Its foreign key can
briefly lock the referenced managed-client table; acquisition is bounded by
`lock_timeout=5s`, and operators must also bound the migration command duration.
Existing configurations with registration disabled never query this table.
Disable registration to roll back this profile; retain its custody/history and
do not remove public-client schema or roll back to public-unaware binaries.

Create the ordinary native `Store`/`Service` with the selected configuration.
Before registration, explicitly provision a securely generated canonical
32-byte token with `Store.BootstrapRegistrationToken(ctx, initialWire, expiresAt)`.
The expiry is an exclusive finite UTC instant with microsecond precision.
Only SHA-256 lookup digest, exact scope/policy bindings and expiry are stored;
plaintext is never retained in a table, command preparation, audit or lifecycle
record. The token must be generated with sufficient entropy, kept out of logs
and delivered through the consumer's trusted startup credential seam. Repeating
the same provisioning preserves its original expiry and consumed state.
Rebinding that wire value to another owner, version or expiry fails closed.

Call `Service.DynamicRegister` with complete public metadata and that original
wire value. The native token row is the authority, not an application allow
decision or a manager session. Current command admission/risk policy is also
required and must support `identity.oauth-server.dynamic-register` at the
configured revision. The configured platform principal uses the existing
coordinator's anonymous-flow namespace for its server-owned command; this
creates no directory user, session, service-account credential or workload.
Under the same protected `Work`, the adapter locks exact token custody, checks
database expiry, inserts the managed public/none client, consumes the token and
persists the existing required effect/audit/lifecycle records. Wrong, expired,
foreign or policy-mismatched custody, bad metadata and competing use cannot
partially create a client or consume the token. Public secrets are never
generated, encrypted, persisted or revealed.

Fresh services discover the registration through the ordinary managed registry.
Use the existing genuine subject/session, consent, code/S256 and token APIs.
Normal owner-authorized `ClientDelete` terminally withdraws this client and its
descendants; registration does not create a separate management endpoint.

After an unknown result, call
`Store.RecoverDynamicRegistration(ctx, originalRequest)` with the same original
initial token and exact metadata. The token must still be unexpired and match
the original owner/audience/version/ceilings. A live journal lease returns
`InProgress` without error. After the existing coordinator proves rollback and
closes the original command as `dependency-failure`, it returns **both**
`NotCommitted` and `ErrUnavailable`. An unavailable error without that exact
outcome is not proof of rollback. A committed original result remains committed
after client deletion. Recovery returns historical `Completion` only, with no
current client or secret, and never executes absent work. Repeated recovery
retains original command identity and terminal classification. Repeating the
original request after terminal noncommit returns that original failure rather
than restarting the command; rollback leaves the initial token unconsumed.

The initial-token reader canonicalizes scanned timestamps to UTC before deriving
command identity, so different pgx scan locations preserve the same original
request. Token-table failures remain `ErrUnavailable`, and cancellation remains
the caller's context error, including after bootstrap's insert has committed.
Actual absent, foreign, expired or consumed custody remains access-denied; an
infrastructure error must not be interpreted as invalid token authority.

The matching `identity/postgres` dependency also recovers an interruption after
the coordinator's durable start but before preparation ciphertext/final-plan
attachment. Its typed decoder admits only this exact native registration
declaration, preserving the original lease/generation, noncommit and audit
guards. `TestNativeDynamicRegistrationInterruptedBeforeRetainedPreparationRecoversOriginal`
exercises this boundary through the real native consumer. No adapter-side
outcome journal or replay substitute is provided; never retry unknown issuance
as new work.

The native regression consumer is
`TestNativeDynamicRegistrationPublicCodeS256DeleteAndOriginalRecovery`, with
separate denial, expiry, contention and commit-fault cases. Local development
with a root/Postgres-only `go.work` is not clean public-consumer evidence.
Matching published dependency pins, ordinary checks, targeted race/fault proof,
independent review and parent integration remain separate obligations. This
profile adds no HTTP/reference route, registration discovery advertisement,
OIDC/device extension or RFC7592 token/URI/management endpoint.

### Optional confidential Basic registration

Additionally set `Protocol.ManagedClients.DynamicRegistration.ConfidentialClients`
to true and provision fresh initial-token custody under that immutable policy.
Both existing public-client flags and the installed registration/public-aware
history remain required. Submit `Public=false` and method `client_secret_basic`
with the same browser metadata. The ordinary managed writer generates a random
secret and stores its client/generation-bound digest in `managed_clients`.
The existing protected coordinator preparation retains encrypted output only
for its original atomic work; registration adds no plaintext secret column,
reveal endpoint, secret journal or replacement coordinator.

The fresh known committed result delivers `ClientSecret` once. Consumed-token
retries, unknown outcomes and `RecoverDynamicRegistration` never disclose it.
Existing Basic authentication and genuine consent/code/S256 protect issuance
after restart; normal owner management deletes the client. Public registration
remains secretless when confidential registration is selected or disabled.

Confidential commands use the distinct exact
`identity.oauth-server.dynamic-register.native-confidential-v1` declaration.
Deploy matching identity-kernel support for interrupted-before-output recovery
before enabling this profile; do not reinterpret the public declaration.
Original custody and immutable metadata bind the class, so changing public to
confidential or vice versa cannot recover or restart the original command.
Use `TestNativeConfidentialDynamicRegistrationBasicCodeS256AndRevealOnce`,
the confidential contention/COMMIT-fault subtests and
`TestNativeConfidentialDynamicRegistrationInterruptedBeforeRetainedPreparationRecoversOriginal`
as focused native regression coverage; these are not whole-program or transport
conformance qualification.

## Optional minimal managed public OIDC

With public management enabled, separately set
`Config.Protocol.ManagedClients.PublicOIDC=true` and configure the existing
`Protocol.OIDCScopes` with `openid`. Keep `ManagedClients.Scopes` OAuth-only and
unchanged. This permits exactly a managed `Public=true`, browser-only client
requesting `openid` alone, with nil `SubjectRegistration` selecting the existing
default public subject. It does not select confidential OIDC, pairwise subjects,
additional identity claims, device flow, RFC7591 or managed public replacement
and secret rotation. Existing independently configured OAuth/static profiles
retain their own settings.

Use matching published root/native versions. Preserve the existing public-client
history and append the existing `SigningMigrationSource` to the exact selected
history when signing is not already installed; no new migration is introduced.
Construct the actual core signing owner and OIDC child, publish its public JWKS,
activate the published key, and use `core.WithOIDC(child)` for client creation,
private get/list, authorization/continuation and token issuance. The actual child
still reads trusted `UserInfoSource` through its original core. An uncomposed
service denies this profile before creating a client, approving an interaction
or consuming a code/refresh bearer. Consumers must independently validate
discovery, issuer, audience, signature, nonce and expiry, then require equal
ID-token/UserInfo subjects.

## Optional managed public account claims

Separately select `Protocol.ManagedClients.PublicOIDCScopes` as an exact ceiling
containing `openid` and only the desired `profile`, `email` and `phone` additions.
It requires native/protocol public-client activation and `PublicOIDC`; that
Boolean alone remains openid-only. Keep the managed OAuth `Scopes` ceiling and
the established genuine configured-client catalog unchanged. This profile selects
only default-subject public browser clients, never confidential/pairwise claims,
device, address/offline access or custom fields. Creation selection alone never
enables metadata replacement; its separate update selection is documented below.

Adopt the matching published root and compose the actual child with the selected
`ProfileUserInfo`, `EmailUserInfo` and `PhoneUserInfo` options. Name requires the
exact existing native `ProfileUserInfoConfig` schema; email uses current native
email/verification selection, including verified non-primary contacts, while
phone uses the existing verified-phone owner. Retain public-client/signing and actual
identity profile/identifier/phone histories; no new migration is introduced.
Genuine manager/session/CSRF creation, current safe reads and native
consent/code/S256 remain the original public paths. Public registration retains
`none` authentication and NULL secret custody; retry/unknown recovery is
metadata-only and rechecks current manager authority.

RPs independently verify discovery/JWKS/signature/issuer/audience/nonce/expiry,
then require equal ID-token/UserInfo `sub`. ID tokens remain minimized.
UserInfo exposes only approved current display name and contact fields; image
and custom profile values remain private. Actual email verification state is
preserved, and pending/unverified phone contacts disclose no phone claims.
Committed name changes may appear on the next authorized read. Contact
verification/removal/replacement withdraws the old grant rather than silently
substituting a new contact or renewing original authority. Refresh and
reconstruction retain the approved scope ceiling and authority deadlines without renewal;
revocation/deletion denies all claim output.

Consent and refresh narrowing must retain `openid` whenever another reserved
OIDC scope remains. The core rejects explicit incomplete sets before delegation;
the native owner uses the same `OIDCScopesComplete` predicate after resolving
inherited scopes, before preparation/consumption. Rejection preserves original
interaction/refresh custody for a valid same-source retry. Pure OAuth-only
narrowing, including the existing static `identity:read` control, remains valid.
This predicate is not a replacement for scope grammar/catalog, consent or
current authority checks. Required audit/outbox effects remain atomic; unknown
completion reconciles the original command without credential disclosure.

## Optional minimal managed confidential OIDC

Separately select `Config.Protocol.ManagedClients.ConfidentialOIDC=true` with
the existing `Protocol.OIDCScopes` containing `openid`, matching published root
support and the actual composed OIDC child. This permits `Public=false`, Basic
browser clients requesting `openid` alone with the existing default public
subject. It does not require `PublicClients`, `PublicOIDC` or their public-client
schema. Keep the managed OAuth-only `Scopes` ceiling unchanged. Pairwise/additional
claims, device registration and OIDC metadata replacement remain unselected.

Use the existing client/consent/signing history and signing lifecycle; this
selector introduces no schema or new custody owner. Creation reveals its random
secret only on a fresh known commitment. Safe get/list, original retries and
unknown recovery expose metadata only; lost committed secret delivery cannot be
recovered as plaintext. Required audit/outbox effects remain atomic with the
existing protected client mutation and exact original recovery.

For rotation, install the existing `ClientRotationMigrationSource` at a new
forward version without rewriting or reordering any installed history, replace
all unaware writers, then select `ClientSecretRotation`.
Rotate using a currently authorized fresh manager and the discovered exact
version. Zero overlap immediately rejects the old Basic secret. Every rotation
withdraws prior consent/code/access/refresh authority even when overlap is
nonzero; obtain a new explicit consent/S256 grant with the current client
version before refreshing. Reconstruct services with the same existing signing
and subject custody to preserve the ID-token/UserInfo subject. Terminal deletion
uses the existing exact-version mutation and denies warm descendants.

### Optional bearer-only UserInfo

Use `NewBearerUserInfoStore(pool, config, keys)` or
`NewBearerUserInfoService(pool, config, keys)` to select native bearer-only
UserInfo. `Config` and the existing constructors retain their previous shape
and behavior. The initial profile admits only managed confidential Basic human
clients with `openid` alone and the default subject; public, pairwise,
additional-claim, workload, device and delegated-access profiles are not selected.
Keep the existing confidential OIDC policy and signing/subject composition.
The root `Service.UserInfoSourceByBearer` accepts only the opaque access bearer;
it does not need an asserted client ID. Compose matching OIDC child support to
expose that flow at the standard UserInfo endpoint.

For the separately selected minimal managed public OIDC profile, use
`NewPublicBearerUserInfoStore(pool, config, keys)` instead. Keep public
management and `ManagedClients.PublicOIDC` enabled, the OIDC catalog at
`openid` alone, and `PublicOIDCScopes` unset. Install the same empty locator
history after the public-client and signing history. Freshly issued and
refreshed access tokens resolve the default OIDC subject with no client
secret or caller-supplied client ID; old tokens are not backfilled.
Client-bound UserInfo and confidential constructors keep their existing
behavior. Static clients, pairwise subjects and additional claims are not
selected by this constructor.

For default-subject managed secretless clients with `openid email`, select
`NewPublicEmailBearerUserInfoStore(pool, config, keys)` and compose the
email-enabled OIDC child. Keep native and managed public clients and
`ManagedClientPolicy.PublicOIDC` enabled; set both the OIDC catalog and
`PublicOIDCScopes` to exactly `openid email`. Install the same bearer locator
history after the public-client and signing history before enabling. Fresh
code exchanges and refreshes record locators without a client secret. UserInfo
returns the current verified native email only with explicit email consent;
narrower `openid` grants return only the unchanged subject. ID tokens remain
claim-minimal. Confidential, static, pairwise, device, workload and other
claim profiles remain unselected; existing constructors do not acquire email
behavior and old tokens are not backfilled.

For `openid profile`, select `NewPublicProfileBearerUserInfoStore` with a
native profile owner and both the catalog and public scope ceiling set exactly
to `openid profile`. This managed secretless, default-subject profile returns
the current consented display name when present. Narrower `openid` grants stay
subject-only; no email is returned and no old token is backfilled. Use the same
bearer locator history as the managed public-email profile.

To also accept managed confidential pairwise clients, explicitly select
`NewPairwiseBearerUserInfoStore(pool, config, keys)` and compose the OIDC
child with the matching subject policy. Install the pairwise subject history
as well as the bearer locator history before enabling either affected path.
Only exact trusted `PairwiseRegistrations` with `openid` alone are added.
The same native grant binding supplies the ID-token and UserInfo subject;
the locator identifies only the access artifact and does not derive a subject.

For default-subject managed Basic clients with `openid email`, select
`NewEmailBearerUserInfoStore(pool, config, keys)` and compose the email-enabled
OIDC child. Set both the OIDC catalog and confidential managed scope ceiling
to `openid email`. UserInfo reads the current verified email for an explicitly
consented email grant; an `openid`-only grant for the same client omits the
email claims. ID tokens do not include email. This does not select pairwise
subjects or other claims, or require a different locator history.

For `openid profile`, select `NewProfileBearerUserInfoStore(pool, config,
keys)` with the matching managed Basic scope ceiling, `ProfileUserInfo` and
profile-enabled OIDC child. It uses the same locator history. The primary
profile supplies the current display name when present and consented; it is
not copied into the ID token or attached to a narrower `openid` grant.

**Install before enabling:** append `UserInfoBearerMigrationSource{Base:
completeInstalledHistory, Schema: config.Schema, Version: nextVersion}` to the
application's existing namespaced migration history and run it with a bounded
context before selecting a bearer constructor. It creates one empty companion
table and its two unique indexes, never scans or rewrites old artifacts, and
never backfills client-bound hashes. Its exact-artifact foreign key briefly
locks the existing artifact table with `SET LOCAL lock_timeout='5s'`; a busy
table fails the install rather than waiting indefinitely. Retry a failed
installation before activation. Existing serving instances do not touch the
table. No production installation or deployment is performed by this library.

Eligible normal code issuance and refresh insert one digest-only locator in the
same original `Work` as the access artifact and required effects. Failure rolls
back all of them. Old access tokens remain usable by the client-bound API, not
by the new bearer-only API; normal refresh can issue a located successor. Keep
at most four outstanding token-key versions, as already required by `Config`.
No raw bearer, new journal, positive cache or renewed authority evidence is
introduced. The existing grant/consent/current-client/signing/session checks and
both client-bound artifact reads still decide access; a locator merely names
the exact artifact and owner. All work shares the original at-most-twenty-second
evidence deadline and any shorter caller deadline.

Rollback selects `NewStore`/`NewService` again; leave the companion table and
rows installed. Unselected writers may continue ordinary OAuth issuance without
locators, and such tokens remain client-bound only. Never remove the table while
any bearer-selected writer/reader still serves. There is no destructive down
migration or bearer-reconstruction repair. Removing an original artifact through
its owning lifecycle also removes its derived locator through `ON DELETE CASCADE`.

The only added serving SQL is below (`s` is the validated, quoted OAuth schema):

```sql
INSERT INTO s.userinfo_bearer_locators(digest_version,digest,artifact_id)
VALUES($1,$2,$3);

SELECT a.artifact_id,a.client_id,a.kind
FROM s.userinfo_bearer_locators l
JOIN s.artifacts a ON a.artifact_id=l.artifact_id
WHERE l.digest_version=$1 AND l.digest=$2;
```

The insert binds `int64`, `[]byte` of length 32 and `string`; lookup binds
`int64` and `[]byte` of length 32. PostgreSQL columns are `bigint`, `bytea` and
the existing text-backed `scope_id`. Lookup uses the locator primary key and
the existing unique artifact-ID index, at most once per retained key; it never
enumerates registered clients or scans all tokens. Each eligible access write
adds one companion heap row, two unique B-tree entries and an exact-artifact FK
probe; existing artifact indexes and update/HOT eligibility are unchanged.
Measure populated selective hits/misses, all retained-key misses, total UserInfo
cost and issuance/refresh write overhead in the application's representative
PostgreSQL environment before activation; tiny correctness fixtures do not
establish production-scale performance.

### Optional managed confidential profile name

Independently set `Protocol.ManagedClients.ConfidentialOIDCScopes` to an exact
ceiling containing `openid` and optionally `profile`, with `ConfidentialOIDC`
and matching `Protocol.OIDCScopes`. Nil leaves confidential creation openid-only
and preserves original policy bytes. This selects only default-subject Basic
browser registrations; it does not select public claims, pairwise claims,
email/phone, device or confidential claims metadata replacement.

Use the actual composed child with `oidc.Config.ProfileUserInfo=true` and
native `Config.ProfileUserInfo` with the exact installed identity schema.
Retain existing client/consent/signing and identity profile history; no new
migration is introduced. Genuine manager creation reveals the Basic secret
only once on a known fresh commitment. Current safe get/list, keyed original
retry and unknown reconciliation return metadata without a secret.

The independent RP uses discovery, actual consent/code/S256 and Basic exchange,
validates issuer/audience/signature/nonce/expiry and requires equal UserInfo
subject. Name reflects current native profile state only with approved scope;
absent or unconsented names are omitted. ID tokens stay minimized. Original
refresh/reconstruction, authority deadlines and consent withdrawal remain
enforced. The maintained `TestNativeManagedConfidentialProfile*` consumer
covers this composition; retained confidential-openid and managed-public-claims
tests continue to cover their separate policies. See the
[selected registration contract](../docs/selected-oidc-profile.md#optional-managed-confidential-profile-registration).

### Optional managed confidential email

For a separate email-only claim selection, set
`Protocol.ManagedClients.ConfidentialOIDCScopes` to `openid` and `email` with
`ConfidentialOIDC` and matching `Protocol.OIDCScopes`. Compose the actual child
with `EmailUserInfo=true` against the existing native identifier/verification
owner. No profile schema or phone selection is required. The exact ceiling
admits at most one of profile or email; combined claims and all other managed
confidential additions remain unselected. Nil retains openid-only behavior and
configuration bytes, and public claim policy stays separate.

Keep existing client/consent/signing and identity identifier histories; there is
no new migration. Genuine manager creation reveals one Basic secret after a
fresh known commitment. Safe private get/list and original-key retry or unknown
reconciliation return exact metadata without secret redisclosure.

`TestNativeManagedConfidentialEmail*` uses genuine password-session authority,
managed Basic custody, native consent/code/S256 and an independent RP without
enabling the unrelated phone fixture. Issuer/audience/signature/nonce/expiry
validation precedes equal-subject UserInfo. Consented current email and actual
verification state appear only in UserInfo; openid-only consent omits both,
and ID tokens remain minimized. Refresh/reconstruction preserve original
authority; real consent withdrawal denies the earlier email-bearing access
while another client remains usable. See the
[selected email registration contract](../docs/selected-oidc-profile.md#optional-managed-confidential-email-registration).

### Optional single-host managed pairwise subjects

With confidential OIDC selected, configure the exact trusted
`Protocol.ManagedClients.PairwiseRegistrations` allowlist using existing
`oauth.NewOIDCSubjectRegistration("pairwise", host, policyID, policyVersion)`
registrations. A manager's `ClientManagementRequest.SubjectRegistration` may
select only one exact allowed registration; every redirect must use its single
registered host. Selection is immutable, confidential Basic/browser/`openid`
only. Nil retains the original default public subject and canonical persisted
registration/request-intent bytes. Additional claims and multi-host sector URIs
are not selected; creation alone enables no metadata replacement. Public pairwise requires the
separate public-class selection below.

Append the existing `PairwiseMigrationSource` after the deployment's actual
client/consent/signing history at a fresh version. Compose the existing OIDC
child with its `SubjectPolicy`; install authenticated encrypted key custody
using `Store.InstallSubjectKey` and activate its writer explicitly. The trusted
managed allowlist selects the existing key-policy owner without requiring a
static pairwise client. Neither client requests nor manager authority supply
derivation material or create key custody. Missing, foreign and retired writer
custody fail closed at native authorization.

`ClientCreate`, safe get/list and original metadata-only recovery retain the
exact subject registration. Existing durable subject bindings keep the same
subject for the same actual tenant/user/sector across clients, reconstruction
and derivation-key rotation; different sectors remain isolated. Reconstruct the
child from `SubjectKeyRegistrations` and retain the original signing, envelope,
command and subject-binding owners. Retiring an inactive derivation key does
not delete bindings or renew existing grant lifetimes.

Adopt matching root and native adapter support before activation; older native
adapters deliberately reject the new non-nil registration instead of dropping
it. Retain the original exact registration allowlist and custody needed for
outstanding commands. Withdrawal of current manager/session/user/client
authority still denies the corresponding operation, and required client
audit/outbox effects remain in the original atomic coordinator work.

### Optional public single-host managed pairwise subjects

Select native and protocol `PublicClients`, root `ManagedClients.PublicOIDC`,
and the separate exact `ManagedClients.PublicPairwiseRegistrations` allowlist.
Use matching root support; public/default OIDC or confidential
`PairwiseRegistrations` alone never selects this profile. Confidential OIDC
need not be enabled. Each public registration is browser-only, `openid`-only,
immutable and bound to its exact trusted single-host sector. Additional claims,
sector-identifier URIs and device registration remain unselected. Metadata
replacement needs the separate public pairwise update profile below. Managers
supply a permitted registration, never subject/key material.

Retain installed public-client, signing and pairwise migration histories; no new
schema is introduced. The public-only allowlist selects the same existing
`InstallSubjectKey`, `ActivateSubjectKey` and `SubjectKeyRegistrations` owners
without a fabricated static or confidential client. Compose the actual OIDC
child and `SubjectPolicy`, publish/activate signing custody and use
`core.WithOIDC(child)`. Genuine manager/session/CSRF authorization, consent and
code/S256 remain mandatory. Current client metadata uses registered `none` and
NULL secret digest; creation, retries and unknown recovery disclose no secret.
Supplied Basic credentials deny rather than downgrading the registered method.

For bearer-only UserInfo, independently select
`NewPublicPairwiseBearerUserInfoStore` and install the existing
`UserInfoBearerMigrationSource` after the complete public/signing/pairwise
history. Its allowlist is exactly `ManagedClients.PublicPairwiseRegistrations`;
public default-subject `openid` clients retain their existing behavior. Compose
the same OIDC child and original subject policy. New eligible code/refresh
issuance records a digest-only locator in the original Work; no old token or
subject is backfilled. The existing public/default and confidential constructors
do not acquire this profile. Bearer lookup reuses the same exact issuer,
environment, audience, original credential/user/directory/policy epochs,
current client/grant and nonrenewing deadline checks, and returns only the
independently verified pairwise `sub`. Ordinary browser signout retains the
existing approved-grant policy; refresh-family revocation and credential/owner
withdrawal deny bearer UserInfo.

Independent RPs must verify discovery/JWKS/signature/issuer/audience/nonce/expiry
and equal ID-token/UserInfo `sub`. Same-sector registrations retain stable
identity through native reconstruction, derivation-key rotation and secretless
refresh; different sectors remain isolated. Current user/client withdrawal,
revocation and missing/foreign/retired custody deny under the original owners
and nonrenewing deadlines. Required audit/outbox effects and metadata-only
unknown reconciliation stay in the existing atomic coordinator; neither
registration class gains a second grant engine or recovery journal.

Public OIDC registration persists the existing public/none metadata and NULL
secret digest. Fresh services resolve it from native current authority. The
selector leaves existing configuration/management identities unchanged: each
new intent binds its exact class/scopes separately, while original command
recovery retains original configuration, keys and current manager authority.
Keep that original custody; changing other configuration is not this selector.
Current client/consent/credential/owner and original freshness fences remain
mandatory. Refresh retains the original subject, revocation withdraws its
access, and terminal deletion never falls back to static authority or revives
through original retry/recovery. Recovery is metadata-only, never token delivery.
This native profile registers no HTTP/Reference routes or private substitute
authority and is not full M31 or whole-platform qualification.

## Optional platform-owned confidential client management

Select `Config.Protocol.ManagedClients` with one exact platform owner, tenant,
redirect allowlist and OAuth-only scope ceiling, plus installed/selected consent
management and existing native prepared request keys. Append
`ClientMigrationSource` after the installed consent history at a new version.
Install while issuance is stopped and replace every accepting old instance
before activation; never rewrite an installed migration. The `managed.` prefix
is exclusive and static collisions deny construction. Constructors do no IO.
The existing selected OAuth discovery advertises this human-web/Basic capability
without requiring a static confidential client. Existing configured workload
clients may coexist; their separate migration and authority requirements remain.

`ClientCreate/Delete` authenticate genuine original current password-session
custody, its nonrenewing sensitive-proof/read deadline, exact origin/CSRF and
the configured application policy on resource `oauth.platform` with the exact
platform-owner ID. Owner configuration is not a manager credential. The policy
decision runs outside protected SQL locks. Its revision is immutable configured
policy; permission changes must advance the existing actor authorization epoch
in `Session.Profile.PolicyNamespace`. The original sealed actor epoch, directory,
credential, session and synchronizer are fenced through their actual owners in
the sole coordinator Work. Changing an unversioned callback is not an atomic
permission-revocation mechanism.

Creation allocates one server-random reserved ID/version1 and random 32-byte
Basic secret. Only its digest persists in the client registry; secret custody
in existing encrypted preparation is never redelivered by retry or recovery.
Delete requires the exact current client/version and advances it to a terminal
tombstone. Registrations cannot edit owner or reactivate; redirect/scope
replacement requires the separately selected metadata-update profile below.
Warm services and direct native readers repeatedly resolve current
registry status. Mutating protocol paths take the client SHARE fence before
grant/consent locks; deletion takes UPDATE, avoiding unbounded artifact fanout.
Lifecycle topics are exactly `oauth_client.created.v1` and
`oauth_client.revoked.v1`, as required by the binding lifecycle catalog.

`Recover` accepts the original current manager session/tenant and exact managed
client ID for `identity.oauth-server.client-create/client-delete`. For an unknown
create, its ID is `ManagedClientPrefix + string(CommandID)`. Retained native
request preparation authenticates original identity/input; the existing journal
alone determines durability. Pending/Unknown is not rollback, and terminal
NotCommitted can retain its original classified error. No recovery returns
secret material, tokens, or new management permission. Retain original policy,
keys and history while recovery remains supported. This profile is not dynamic
registration transport, user/org ownership, workload or OIDC
client management, nor complete M30 support.

### Authenticated safe metadata discovery

The same selected managed-client profile supplies optional `ClientReader` via
`Service.ClientGet/List`. No new migration or endpoint is installed. A fresh
service can list active managed IDs/versions, get one safe registration, then
submit the discovered current version to the existing rotation/deletion APIs.
Those mutations still require their original fresh password proof, CSRF and
request-key authority; a read result grants none of them.

Each private read independently authenticates the borrowed native session and
exact `identity.oauth-server.client-get` or `client-list` platform permission.
It compares the original sealed session/actor/tenant, repeats current policy,
owner and client-version/status checks, and preserves the original exclusive
<=20s app/primary-read deadline without renewal. Reads require a current verified
password session, but not the mutation-only 15-minute freshness or CSRF fields.
Policy callbacks run without SQL locks. Permission withdrawal must still advance
the existing actor epoch, as for management above.

List requires limit1..100 and returns stable ID-ordered keyset pages. A cursor
binds tenant, immutable owner, authenticated actor, limit and configured policy;
it is neither authorization nor an enduring multi-page snapshot. Deleted/static
clients are excluded. Only safe registration metadata is selected: no current or
predecessor secret digest, encrypted preparation or bearer custody. Projections
own their collections. Late rotation/deletion/permission changes, cancellation
and unavailable authority return no partial page or cursor; retries recheck
current authority. Reads do not create commands, audit, outbox or lifecycle
effects and do not use a positive cache.

### Optional bounded secret rotation

Append `ClientRotationMigrationSource{Base: installedClientHistory, Schema: ...,
Version: nextVersion}` without rewriting prior bytes. Stop serving, install the
forward history, replace every old accepting instance, then set
`Config.ClientSecretRotation=true`. Managed clients/consent management are
prerequisites. Constructors do not install or inspect schema.

`ClientRotateSecret` requires the exact current client/version, original fresh
password-session/manager policy, origin/CSRF and native request key. `Overlap`
is explicit 0..24h at microsecond precision. The registry retains only digest
verification and at most one predecessor. The successor is immediately valid;
the predecessor expires exclusively at the original stored timestamp. Zero
overlap withdraws it immediately; a second rotation drops any older predecessor.
Deletion withdraws both. No positive authentication cache or outage fallback
exists. All Basic consumers retain the original matched slot and earliest
<=20s read/predecessor deadline through SQL waits and final delivery fences.

Every rotation advances actual client authority. **All pre-rotation grants,
codes, access/refresh tokens and consent are invalid, including during overlap.**
The application must request and explicitly approve a new authorization at the
new version; old Basic can only authenticate those new-version grants while its
overlap remains live. A resource verifier's trusted selected client version must
likewise be advanced explicitly; it never retargets itself.

`identity.oauth-server.client-rotate-secret` uses original encrypted request-key
preparation and the same sole Work, required audit and outbox owners. Its event
is `oauth_client.secret_rotated.v1`. Only the fresh known-committed invocation
reveals the successor; keyed retries, unknown COMMIT and metadata-only `Recover`
never disclose it or repeat the version change. Recover uses the original
CommandID/ClientID/TenantID/current original manager Session, without Token or
client authentication, including after deletion.

### Optional complete managed metadata replacement

Append `ClientUpdateMigrationSource{Base: installedRotationHistory, Schema: ...,
Version: nextVersion}` without changing prior migration bytes. **Stop serving,
install the forward history, replace every accepting old/unselected instance,
then enable `Config.ClientMetadataUpdates=true`.** `ClientSecretRotation` and
its installed history remain required. Do not return to old binaries after a
metadata update: they assume registration version equals secret generation and
fail closed on separated counters. Constructors neither install nor infer schema.

`ClientUpdate` accepts exact existing management custody (current ID/version,
immutable owner/tenant, original fresh password session, origin/CSRF and native
request key) plus complete nonempty `Redirects` and `Scopes` replacements within
the configured immutable ceilings. `Management.Public` must match the discovered
immutable registration class. Public OAuth browser clients require both existing
`PublicClients` selections and installed public-client history; `false` preserves
confidential Basic updates. No patch merge, resource/authentication-method
edit, class conversion, secret input or additional ownership is accepted. Even an
identical replacement advances authority exactly once. **All old consent,
interactions, codes, access and refresh grants are invalid.** Unchanged Basic
custody, or public `none` authentication, performs only NEW explicit
consent/code/S256 authorization at the new registration version; removed
redirects/scopes deny on warm ordinary services.

Only registration authority advances. Both digest bytes/generations and any
predecessor's original exclusive overlap expiry remain unchanged. Later rotation
advances registration and secret generation independently; the immediately older
generation alone overlaps, and deletion still retires every slot. New encrypted
preparation captures the actual secret generation. Published preparation without
that optional field retains its original coupled client-version interpretation,
never a generation inferred from today's aggregate. Existing history, digest
framing and original recovery remain intact.
Public metadata updates keep every secret slot null and its bookkeeping
generation unchanged. They use the already installed update/public constraints;
no additional migration or registration access token is required. Workload and
unselected OIDC metadata updates and RFC7592 management remain excluded.

`Protocol.ManagedClients.PublicOIDCUpdates=true` separately selects replacement
for an already-supported public/default-subject/openid-only OIDC browser client.
It requires existing `PublicClients`/`PublicOIDC`, composed OIDC core/child, and
the same installed public/rotation/update histories. No additional migration is
needed. Send the existing `ClientUpdateRequest` with `Management.Public=true`,
the discovered ID/version and genuine original management custody, complete
redirect/post-logout replacements within the fixed ceilings, and unchanged
`Scopes: []string{"openid"}`. Creation does not implicitly select this operation.

The shared structural predicate checks ORIGINAL and replacement registration
before metadata is overwritten, including under the existing protected root
lock and final Work fence. Default subject registration, `none`, owner, resource
and all null secret slots are preserved. OIDC/OAuth conversion, confidential,
pairwise, additional-claim, device-OIDC and workload replacements are excluded;
the existing OAuth path still preserves its supported device flag. The new
omitted-zero selector leaves old canonical policy/intent bytes unchanged.
Every actual replacement advances client authority once: old consent,
codes/access/refresh and UserInfo access deny; new exact redirects require fresh
explicit consent and S256. Subject derivation and signing stay with existing
owners; replacing redirects does not change the default subject.

The native consumer `TestNativePublicOIDCClientUpdate*` starts with real password
session/client issuance and independent RP discovery/S256/ID-token/UserInfo, then
exercises replacement, original recovery, current denial and contention. It does
not provide HTTP/Reference routes or broaden OIDC/whole-unit qualification.

Independently select `Protocol.ManagedClients.ConfidentialOIDCUpdates=true`
alongside `ConfidentialOIDC` for the existing Basic/default-subject/`openid`-only
browser class. Use the same `ClientUpdateRequest` with `Management.Public=false`;
creation enablement alone still denies replacement. Actual OIDC composition and
the installed client/consent/rotation/update/signing histories remain required;
no public-client history, new migration or custody owner is introduced. The same
shared original-profile predicate runs at the protected Work fences. Basic digest
bytes/generations and original overlap expiry remain unchanged; no new secret is
issued or revealed on update/retry/recovery. All old client-version consent,
codes/access/refresh/UserInfo deny; fresh consent/S256 uses the same Basic secret
and default subject. Pairwise/claims/device/workload OIDC updates, authentication
changes and RFC7592 stay excluded. `TestNativeConfidentialOIDCClientUpdate*`
consumes actual creation, independent RP validation and the original native
replay/rollback/lost-COMMIT owner, without adding an HTTP route or new engine.

For already-supported confidential single-host pairwise clients, additionally
select `Protocol.ManagedClients.ConfidentialPairwiseUpdates` alongside
`ConfidentialOIDCUpdates` and the existing exact `PairwiseRegistrations` ceiling.
Keep `Management.Public=false` and `Scopes: []string{"openid"}`. No request
`SubjectRegistration` edit is permitted: the original value, policy/key version
and sector remain unchanged, including under protected mutation/recovery fences.
Replacement redirects must retain that sector even when another host is in the
global redirect ceiling. Subject custody remains with the existing installed
pairwise keys/bindings; new grants reuse the same stable binding, not a new subject.

For already-supported public single-host pairwise clients, independently select
`Protocol.ManagedClients.PublicPairwiseUpdates` alongside `PublicOIDCUpdates`
and the exact `PublicPairwiseRegistrations` ceiling. Use a matching public root
version and the same installed public/rotation/signing/pairwise/update history;
no new schema or native selector is needed. Keep `Management.Public=true`,
`Scopes: []string{"openid"}` and the original subject registration. No request
subject edit or class conversion is accepted, even when the target subject
policy or redirect host is otherwise trusted for another client. The shared
predicate repeats at the original protected Work fences; public secret slots
remain null, the authority version advances once, and old consent/grants deny.
Fresh independent RP consumption retains the original pairwise subject.

`TestNativePublicPairwiseClientUpdate*` covers the actual public none/S256/RP
consumer, manager/owner/CSRF/version/sector denials, required-effect rollback,
and lost-COMMIT recovery followed by current-authorized exact replay. The new
update-only selector leaves retained native preparation identity unchanged.
It adds no HTTP/Reference enablement, subject-key owner or recovery engine.

For already-supported public account-claims clients, additionally select
`Protocol.ManagedClients.PublicOIDCClaimsUpdates` alongside `PublicOIDCUpdates`
and the existing exact `PublicOIDCScopes` ceiling. Keep `Management.Public=true`
and the default subject. Complete OIDC scope replacements may narrow/change
selected profile/email/phone scopes within that ceiling but must retain `openid`;
OAuth/OIDC conversion and confidential/pairwise claims remain excluded. Actual
native profile/contact and child UserInfo composition are unchanged prerequisites.
Old consent/code/access/refresh/UserInfo deny; fresh explicit consent/S256 grants
only the new selected claims, with independently verified unchanged subject.

For already-supported confidential account-claims clients, additionally select
`Protocol.ManagedClients.ConfidentialOIDCClaimsUpdates` alongside
`ConfidentialOIDCUpdates` and the existing exact `ConfidentialOIDCScopes`
ceiling. Keep `Management.Public=false`, Basic authentication and the default
subject. Complete scope replacements stay within that ceiling and must retain
`openid`. Pairwise, device and public-client claims remain excluded, and the
update selection alone does not admit a claims change. The original Basic
secret generation is preserved; no secret is issued or revealed on update
or retry. Old access, refresh and UserInfo deny after the update.
Fresh explicit consent/S256 with the original Basic credential grants only the
new scopes, under the same subject. Exact retry returns metadata of the
original replacement. `TestNativeConfidentialClaimsUpdateOriginalBasicAndFreshConsent`
covers this with no new schema.

Both operation selectors default to false and do not change retained native
preparation identity. Reuse installed client/rotation/update/signing plus the
selected public or pairwise history. Existing `ClientUpdateMigrationSource` may
append at a fresh version after that deployment's populated history without
rewriting old SQL; no new schema or management engine is introduced.
`TestNativeRetainedOIDCClientUpdate*` consumes genuine creation and independent
RP flows, required-effect rollback, current denial and lost-COMMIT recovery.

The existing sole Work serializes update/rotation/deletion and ordinary grant
admission on the same client root, preserving original <=20s authority through
callbacks, SQL waits, commit, delivery and retries. Exact platform policy runs
outside protected locks; existing actor-epoch withdrawal and required risk,
audit/outbox effects still apply. The canonical operation is
`identity.oauth-server.client-update`, audit action
`identity.oauth_server.update_client`, and lifecycle topic
`oauth_client.configuration_changed.v1`. Failure/unknown returns Completion only.
Committed retry metadata describes the ORIGINAL replacement, not today's client;
it never repeats a mutation or reveals a secret. `Recover` uses the original
operation/command/client/tenant/current original manager Session and reconciles
metadata only. Fresh invocation custody cannot renew retained preparation's
original deadline. Use a current read and new explicit key for a later change.

The optional [selected OIDC profile](../docs/selected-oidc-profile.md) adds native
encrypted ID-token preparation, subject-bound UserInfo and public signing-key
lifecycle. Install SigningMigrationSource before enabling it; existing OAuth
history and current identity/session/grant owners are retained.
Explicit child `EmailUserInfo` with a matching openid/email extension catalog
adds consented email UserInfo from the existing native identity repository.
Repeated owner/token/consent/key checks retain the original earliest validity
deadline; changed identifier authority denies old grants. No claim callback,
email copy in OAuth persistence, or new migration is required.
Explicit child `PhoneUserInfo` with matching openid/phone scope permission uses
that same native custody path. Actual phone workflow/OTP owners establish
canonical E.164 possession; the child omits pending/revoked contacts and emits
only consented UserInfo phone claims. Native removal/replacement withdraws old
grant authority immediately; a new genuine session/approval is needed to reflect
the changed contact. Identifier cascades may remain pending: epoch-based denial
does not claim every downstream cleanup acknowledgement completed.
Registered pairwise clients additionally require `PairwiseMigrationSource`
appended at a fresh version. Native `InstallSubjectKey` authenticates/stages
encrypted HMAC custody; `ActivateSubjectKey` selects new writers. Authenticated
Authorize Work atomically resolves the stable sector binding before any ID-token
preparation. Original grants keep that binding through code/refresh/UserInfo.
For genuine account choice plus explicit immediate reauthentication, select
`NewPairwiseFreshAccountSelectionStore` or its
`NewPairwiseFreshAccountSelectionBearerUserInfoStore` composition. The existing
freshness owner requires actual new same-account B2 under original A custody;
late pairwise binding retains the selected B sector mapping and original
continuation deadline. Positive selected pairwise age remains closed in these
constructors. See the
[bounded profile](../docs/selected-oidc-pairwise-account-selection-fresh.md).
`NewPairwiseMaxAgeAccountSelectionStore` and
`NewPairwiseMaxAgeAccountSelectionBearerUserInfoStore` optionally compose the
existing selected-age owner: current B needs no new authentication, while
expired B requires actual same-account B2 under original A custody. The stable
sector mapping and original continuation/deadline are retained, including a
classified post-start age-expiry retry. See the
[bounded profile](../docs/selected-oidc-pairwise-account-selection-max-age.md).
`SubjectKeyRegistrations` reconstructs retained encrypted custody/current writer;
same-material rewrap and `RetireSubjectKey` preserve all subjects and immutable
key-version tombstones. These are trusted deployment operations, not client CRUD.
No migration or IO runs in constructors. See the linked profile for activation,
overlap, fail-closed stale-instance behavior and wrapping-key removal boundaries.

Multi-host clients select root `SectorValidator`'s actual HTTPS-validated
registration and its opaque `Config.Protocol.SectorRegistrations` evidence
before native construction. The URI host is the sector. Missing/foreign/stale
client version or changed URI/redirect set denies admission; loading stored
policy requires another actual validation fetch. Existing bindings and migration
bytes are reused, with no runtime document TTL or network renewal. See the
selected OIDC profile for explicit egress pins, TLS trust and document limits.

Selected OIDC login/maximum-age requests retain their original encrypted native
continuation and return `FreshAuthenticationRequired` when another password
authentication is needed. Complete genuine password sign-in, then call
`Continue` with that continuation, the new current session and its synchronizer.
The native owner checks the same tenant/user, distinct post-request proof and
both source authorities; source adoption, consent and code commit atomically.
Original client/request/subject/deadlines survive. Metadata-only `Recover`
requires the exact new session authenticated by original preparation even when
the grant update rolled back; historical `NotCommitted` retains its failure error.
Use matching core/child/native versions: selected results echo the original
request, and native pre-Work child decisions remain fenced through core return.

Exact OIDC `prompt=consent` always uses this existing protected interaction,
including when bounded prior consent is reusable for `prompt=none`. No approval
row is renewed before explicit `Continue` approval; denial spends only this
interaction and issues no code/token. Current session/CSRF and maximum-age policy,
original authority/deadlines, required effects and metadata-only recovery remain
unchanged. Compose matching core/child/native versions; no additional migration
or mandatory silent-consent bootstrap is introduced.
If a committed code/continuation expires before core delivery, retain the
metadata-only historical command ID for `Recover`; the withheld credential
cannot be replayed and its delivery error does not prove absence of commit.
Append the shared kernel's `OAuthReauthenticationMigrationSource` at a fresh
allocated version before enabling this profile. It permits the closed denied
`OAuthReauthenticationRequiredError` classification without rewriting installed
journal migrations.
Only its actual terminal `NotCommitted` receipt permits a genuinely new login
to select another random attempt on the same original continuation. The sole
coordinator checks that receipt and advances the native current-attempt pointer
atomically with acknowledged preparation start. Pending, Unknown, committed and
other failures never permit that handoff. Original-attempt recovery remains
independent of the pointer; no private login engine or outcome journal is added.

`NewService(pool, Config, keys)` composes the native primary session reader,
OAuth participant and root protocol. `NewStore` exposes that same participant
for explicit composition and metadata-only `Recover`; applications do not
implement a domain store, transaction callback or authentication engine.

## Startup and migrations

Supply an existing primary PostgreSQL pool and actual public native
configuration for the identity coordinator, password-session admission,
authorization policy, risk counters/lockouts, token digests and envelope keys.
Configured clients are immutable platform-owned public or confidential Basic
registrations. Statically configured confidential clients require exactly one startup verifier matching
their ID/version; the root's [configured secret policy](../docs/selected-profile.md)
requires retiring old instances and advancing client version when secrets change.
No plaintext client secret enters OAuth SQL, preparation, audit or outbox. All four
canonical OAuth operations must select the current Privileged risk policy with
exactly `velocity` required. Unavailable additional mandatory providers deny at
construction; CredentialMutation provider custody is not reused for Privileged.

Before enabling calls, install public owners' histories: identity kernel and
generated-output/counter preparation, directory/credential/authorization
authority, password sessions/CSRF, protected counters/lockouts, audit, outbox and
the identity outbox participant. Install this module's `MigrationSource` in a
dedicated schema with a permanently allocated positive migration version.
Use the migration backend's separate **`ForNamespace` history**; do not mix
unrelated owners' histories under the default ledger.

Construction never installs/adopts tables, generates a token or performs IO.
The base OAuth schema requires no device, OIDC, organization or API-key store.
It owns no foreign keys over identity users or local sessions. Durable records
contain keyed bearer digests and bounded nonsecret projections. Only existing
coordinator authenticated encrypted preparation retains generated delivery
custody. Child records retain exact root, parent and issuing-command lineage;
parents cannot be deleted while descendants reference them.

Optional `Protocol.Discovery` selects the core's typed OAuth-only metadata on
the existing native service. Install a matching discovery-capable root/module
version and provide the actual trusted endpoint URLs before enabling it; no
schema migration or native recovery-identity change is involved. The application
still owns TLS and endpoint registration. The
[independent client consumer](discovery_integration_test.go) loads that metadata
and uses the pinned `golang.org/x/oauth2` client for real code/S256 exchange and
refresh before revoking through the discovered endpoint. Its in-process
transport is a test seam, not a shipped HTTP server or resource verifier.

Consent has an independent server-owned ID and positive version. Explicit
approval inserts 0-to-1 or advances that same row's version using a fenced CAS;
it is not derived from a grant ID. The native owner records the actual SQL
mutation in the sole Work, and the real outbox atomically writes the primary
grant event and secondary `consent.created.v1`/`consent.reconfirmed.v1` event.
Failure of either notification rolls back consent, code, success-audit and grant
effects; the coordinator may retain its separate failed-attempt audit.
The exact [owner event catalog](../docs/selected-profile.md#native-lifecycle-owner-catalog)
explains new informational transitions and consumer impact.

Use independently generated versioned keys for token/session lookup, CSRF,
command intent/fingerprints and envelope custody. Retain every key/configuration
required by outstanding grants and command recovery. Client policy/version
changes cannot silently widen historical authority.

## Optional workload profile installation

For an explicit `Client.Workload`, append `WorkloadMigrationSource{Base: prior,
Schema: dedicatedSchema, Version: nextAllocatedVersion}` to the **same OAuth
history namespace**. `prior` includes the exact published `MigrationSource` and
`nextAllocatedVersion` follows every prior version. Apply before selecting the
workload client. The forward extension preserves populated human grants,
consents, parent links and existing history checksums; web-only configuration
does not require it. It does not backfill humans into machine identities.

The extension changes nullable user/typed source checks, adds a generated root
discriminator and a unique composite root reference plus artifact foreign key.
Workload artifacts must be root access records with no consumed/refresh/code
state; their discriminator must match the actual root. Schedule an exclusive
migration window without concurrent issuance and allow table/index/WAL
headroom. This correctness index is not a performance optimization. There is no
down migration deleting grant history; retain old configurations for recovery.

Supply immutable platform/client/tenant/service-account/scopes/resource/TTL
policy and `Config.WorkloadAuthority` naming the actual directory and workload
authorization namespace. Explicit trusted owner bootstrap must already exist;
constructors/readers never create it. Workload-only configuration may leave
`Session`/CSRF empty; mixed configuration still requires the existing genuine
password-session owner. The [workload consumer](workload_integration_test.go)
installs actual public owner histories but performs no human signup or session
issuance, and asserts actual service-actor audits and root-access lineage.

Workload unknown issuance recovery uses the returned original command ID,
token operation, owning Basic client custody, and **empty Token, TenantID and
Session**. It authenticates retained encrypted preparation before metadata
reconciliation; it never delivers access or creates another command. A fresh
`client_credentials` call is a separate issuance, not an unknown-outcome retry.
Retain original configuration/keys and retire old instances on configured-secret
changes as for web clients. Owning introspection reads workload epochs instead
of human/session authority; its subject is the configured service account.

## Optional workload access exchange

The [finite restricted profile](../docs/workload-exchange.md) uses existing
`Store.Token`/`NewService` and `Store.Recover`. Append
`WorkloadExchangeMigrationSource` after `WorkloadMigrationSource` during an
exclusive schema window. Existing rows remain intact and ordinary unselected
services retain their history. Replace unaware accepting writers before
selecting `Protocol.WorkloadExchange`; mixed or off-profile rollback is unsafe.

Set `WorkloadExchangeClientNamespace` to a separate authorization namespace,
different from `WorkloadAuthority.PolicyNamespace`. An authorized consumer
lifecycle explicitly initializes each real public authorization `AuthorityScope`
at `(tenant, namespace, client.ID)` to the registration's exact `client.Version`.
Requests never create rows or adopt whatever current version happens to exist.
`AdvanceAuthority` withdraws that client's roots/descendants **and new issuance
from its unchanged registration**, without withdrawing another client sharing
the service account. Reactivation needs explicit newer matching registration/
secret adoption; old lineage never revives. Preactivation roots lacking the
original client epoch cannot be adopted by selected exchange: reissue explicitly.

Each root and immediate parent link refers to its stored `metadata_version`,
not the mutable grant version. The forward migration records existing rows as
known original metadata revision one, without asserting their past active state.
This revision owns immutable token identity, purpose, payload, parent and expiry;
legitimate native transitions never replace them. Mutable active/revoked state
remains a separate actual primary read and protected fence for every ancestor.

Every exchange/introspection checks actual current client/workload/directory and
root/ancestor state. Missing, stale or unavailable required authority denies.
Original source-observation provenance remains unchanged; a genuine subsequent
primary read creates a separate bounded current observation, not a longer token
expiry. No positive cache or invalidation message is introduced.

Active sources remain reusable for independent exchanges. Zero trusted
`TokenRequest.CommandID` creates a fresh command; an explicit original ID retries
only the retained source/client/scope/target intent. No nonstandard form or header
is required or accepted. Lost COMMIT acknowledgement, exact retry and
`Store.Recover` reconcile that original command with source token and Basic
client; changed intent conflicts. Metadata recovery never reveals the generated child. Child, required
service audit, `oauth_access.exchanged.v1` lifecycle and native effect commit
atomically. The source token and original grant are not consumed or widened.

Compose any selected `ConsentExpiryMigrationSource` before the final exchange
suffix. Existing populated parentless silent codes remain valid, and both silent
and delegated workload issuance continue afterward. Loading consent-expiry
history after exchange is rejected before database mutation; historical migration
SQL and checksums are unchanged.

The standard request adds `SubjectToken`, `SubjectTokenType`,
`RequestedTokenType` and exclusive `Audience`/`Resource`, as required by the
shared-issuer amendment over the historical three-grant planning row. API-key,
actor, organization, human, private-session, JWT, device and HTTP/reference
exchange variants remain unselected; this is not full M33/unit closure.

## Optional workload resource verification

`NewWorkloadResourceVerifier` uses the selected native Basic workload and
restricted opaque-token exchange histories. Bind trusted startup policy to
one platform, workload, calling client and registration version, machine
tenant, directory policy, and target resource. No request chooses a tenant
or supplies a human actor. Startup does not create schema or authority.

Call `Verify` with the original opaque access token and the required scope.
The verifier checks current native directory, workload, calling-client and
root/parent authority. Use `RequireScope` on the returned machine principal
immediately before the operation; it preserves the original read deadline.
Apply business and row-owner policy separately. This profile does not select
customer delegation, JWT, or managed clients. The ordinary constructor does
not cache positive decisions.

Select `NewCachedWorkloadResourceVerifier` separately to reuse a positive
decision in the same process, for the same token and exact scope. Supply a
bounded `ResourceCachePolicy` whose read, clock and decision budgets fit the
ten-second reserve. A cache hit keeps the original evidence deadline and
cannot outlive the access token. After expiry the verifier requires a real
native read; a failed refresh denies rather than returning stale authority.
No invalidation channel or shared cache is required.

## Optional own-consent profile installation

The separately selected [direct resource verification profile](../docs/selected-resource-profile.md)
uses this installed consent-generation barrier; it cannot select a legacy
adapter without `ConsentManagement`.

Append `ConsentMigrationSource{Base: prior, Schema: dedicatedSchema,
Version: nextAllocatedVersion}` to the same OAuth history namespace. Base may
include the workload extension but need not require it. The migration retains
installed history bytes and grant/artifact lineage, binds already-approved human
grants to their actual independent consent, and records exact original client
policy fingerprints from code-issuance provenance. Missing/ambiguous provenance
or conflicting objects fail transactionally rather than being adopted.

This ALTER/backfill/reference-constraint migration requires an exclusive window
with issuance stopped and table/index/WAL headroom. Retire old binaries and
unselected configurations, install the extension, then enable
`Config.ConsentManagement=true` on **every** serving human-token instance before
resuming traffic. A configuration that omits consent fences must not remain a
parallel accepting path. No workload-only service selects human management.
Published base/workload migration bytes are unchanged; there is no destructive
down migration or background cleanup journal.

`Service.ConsentGet/List/Delete` and the native Store implement the canonical
own-consent operations. Commands borrow current genuine browser/CSRF custody and
never select another effective user. Delete rechecks actual current session,
directory, credential and policy through public owners, same-browser CSRF and
the sensitive 15-minute original-authentication cap before and after waits.
It advances one versioned consent-generation barrier and writes its actual
participant receipt/audit/`consent.revoked.v1` in the sole Work. Approval and
refresh lock that consent before grant/artifact state; withdrawal does not lock
an unbounded grant set. Tokens fail closed against current consent state and
generation. Explicit later approval does not revive earlier generations.

Unknown delete recovery supplies `OperationID=identity.oauth-server.consent-delete`,
the original CommandID/ConsentID/ClientID/TenantID and current original Session,
with Token/client-authentication empty. It authenticates the retained original
preparation before metadata reconciliation. Do not retry a new withdrawal to
resolve uncertain commitment. Keep original configuration and keys for recovery.

### Optional strict own-consent narrowing

After the consent profile is installed and selected everywhere,
`Config.ConsentNarrowing=true` adds `Service.ConsentUpdate` and the optional
`ConsentUpdater` capability; it does not change `ConsentManager`. Configure the
existing kernel `Config.RequestKeys` owner and install its
`RequestKeyPreparationMigrationSource` before selection. No further OAuth
migration is needed. Application authorization must explicitly permit
`identity.oauth-server.consent-update` (Privileged risk) and its recovery action;
the same real session, CSRF, admission, audit and outbox owners remain in use.

The request fixes the own consent ID/version, configured client ID/version and
resource. Only a nonempty strict subset of the persisted approved scopes is
accepted; empty, unchanged, expanded and foreign sets deny. Subject, actor,
tenant, client and resource cannot be edited. Original password completion must
remain younger than 15 minutes and generally fresh, including after lock waits;
repeated reads or retries do not renew the original admission deadline.

The kernel binds the request key to its original random command and
authenticated encrypted input before execution. Retry with the same original
browser, exact CSRF and intent; a changed intent returns `ErrConsentConflict`,
not another command. Neither the key nor historical mapping possession proves
authentication. Keep the original key, command, configuration and encryption
keys while outcome reconciliation may be needed. Selecting this new capability
does not change the configuration identity of existing grants or delete recovery.

One sole-coordinator Work advances the same consent's version and generation,
narrows its scopes and emits `consent.scope_changed.v1` with the actual consent
identity/version and `identity.oauth_server.revoke_consent` audit action. Every
old-generation code, access, refresh and UserInfo authority denies, even when
its scopes happen to fit the new set. An explicit new narrowed authorization is
required; no old descendant is rebound and no new token is returned by update.
Required outbox failure rolls back the scope/version/generation and receipt.

Unknown update recovery supplies
`OperationID=identity.oauth-server.consent-update`, the original
CommandID/ConsentID/ClientID/TenantID and current original Session, with
Token/client-authentication empty. A new Store authenticates both the original
kernel request preparation and feature preparation before reconciling metadata.
It neither executes narrowing again nor redelivers credentials. A same-key
retry returns only the original completion, never another generation advance.

## Optional bounded OIDC silent reauthorization

Select matching root/OIDC child versions and existing consent management, append
`ConsentExpiryMigrationSource{Base: installedOAuthHistory, Schema: ...,
Version: nextVersion}`, then explicitly set `ConsentReuseTTL` to 1s..24h at
microsecond precision. Zero selects legacy writers before activation only.
Stop accepting writers, install the forward history, and replace every old
accepting instance before activation;
old published SQL and retained preparation must not be rewritten. After activation
EVERY accepting writer must retain a positive TTL; mixed/zero-writer rollback is
unsupported, and history is not reversible. Revoke consent to withdraw reuse.
The additive
history preserves existing ordinary/workload parent constraints and marks only
genuine silent root codes. Constructors perform no migration or IO.

Only a new explicit approval captures `granted_at + ConsentReuseTTL`. Legacy NULL
expiry is never backfilled or reusable. Silent issuance, scope narrowing,
recovery and configuration increases never renew that original bound; a reduced
configured ceiling may conservatively deny an older approval. The TTL stays
outside the legacy configuration identity so changing a reuse ceiling does not
strand unrelated grants or retained original preparation.

`prompt=none` independently verifies the exact current session, client/version,
tenant/subject/resource and approved scope subset. Current approval is locked
and fenced in the sole existing authorize Work; no continuation, approval audit
or consent write is created. Session/max-age failures before a command starts
return `login_required`; missing/NULL/expired/withdrawn/insufficient/stale-client
approval returns `consent_required`. Already-started late denials preserve their
command/durability classification and disclose no credentials or redirect.
Original exclusive session/credential/read/max-age/approval deadlines survive
SQL waits and final delivery, without positive caching or fresh observation
renewal. Required risk/audit/outbox failures roll back issuance atomically.

Original authorize COMMIT ambiguity uses the existing `Recover` operation and
metadata only: neither retry nor recovery reveals a code, creates a replacement
grant, or renews approval. The selected consumer is static human OIDC
registration. Managed OAuth client update/rotation/deletion remain OAuth-only,
not newly supported OIDC-management variants.

## Unknown outcomes

Cancellation, connection failure and lost COMMIT acknowledgement do not prove
rollback. Preserve the returned original `CommandID` and original custody.
Do not retry issuance or generate a replacement token to resolve uncertainty.

`Store.Recover(ctx, RecoveryRequest)` supports exactly selected authorize,
continue, token and revoke canonical operation IDs:

- Initial authorization: original current browser, tenant, configured client
  and command ID. The encrypted original client/session binding is authenticated.
- Consent: the same browser/tenant plus original client-bound continuation and
  its preallocated transition ID.
- Token or revocation: original client-bound protocol bearer and its exact
  preallocated transition/replay ID, plus `ClientAuthentication` under that
  client's configured method, without a browser or caller-selected user.

The result contains only outcome, command ID and bounded retry metadata.
Live leases remain observational. Only the original coordinator and unanimous
native participant evidence reconcile noncommit after expiry. Committed
recovery never reveals an unknown code/token, renews authority or executes again.
When committed delivery was lost, start a new authorized interaction instead
of treating historical metadata as a recoverable bearer.

## Prepare a private session access proof

`NewSessionAccessProofService` explicitly selects one configured public
browser client, resource, and scope set. Use the existing managed consent,
request-key, command counter and capability issuance histories. Configure the
same capability issuer and its encrypted preparation codec with retained keys.
Authorize `identity.oauth-server.session-token-prepare` for the request-admission
lookup and the authenticated user. `Prepare` requires the original browser
session, origin, CSRF token and idempotency key.

The first known commit returns one unused proof, bounded by one minute and
the original session expiry. With `ConsentReuseTTL` selected, the original
approval deadline also bounds each proof; an expired or legacy approval without
a deadline must be explicitly renewed. A retry or unknown completion returns no proof.
Preparation does not create an access grant, select an HTTP route, or modify
the standard token exchange.

After installing `SessionAccessMigrationSource`, compose
`NewSessionAccessService` with that proof owner, the existing issuer's signing
authority, and independent subject and digest keys. Keep the subject key stable
and retain digest key versions until their grants have expired. `SessionToken`
requires the same current browser and CSRF proof, the prepared command and
grant identifiers, and a request key scoped to the exchange. Its caller policy
must authorize `identity.oauth-server.session-token` for request admission and
the authenticated user.

The first known commit returns one reveal-once private JWT. Its grant and
keyed commitment are stored with the proof use; the JWT itself is not stored.
Retry the same request key and original proof bytes to reconcile an unknown
outcome without receiving another JWT. This native operation does not enable
an HTTP route or issue access or refresh tokens through the standard endpoint.

Select `NewSessionAccessResourceVerifier` with the same service and trusted
tenant, client version, resource and scope policy. Verification accepts only
the private compact JWT, then checks the exact stored issuance, original
session and family, current account authority, consent, client and signing key.
It uses the issuer's clock. In the default uncached mode, each call performs
current primary reads. An explicitly configured cache reuses only the original
matching scope decision until its existing deadline, at most 20 seconds after
the first authoritative read. Copying that principal cannot extend the window.
Missing, expired, revoked or unverifiable authority does not admit a request.

### Optional HTTPS session-token route

Select `github.com/faustbrian/go-identity/http/oauthserver/base` and register
`NewSessionTokenFeature` with the ordinary identity HTTP builder. Supply the
same native cookie session service, its exact HTTPS tenant origin, and a
strict keyed rate store with its atomic history installed. Adapt the feature's
typed exchange input directly to `SessionAccessService.SessionToken`: forward
the resolved tenant, client IP and origin, the original cookie, CSRF token and
idempotency key, and the prepared proof, command ID and grant ID. Do not select
audience, user, client, or scopes from browser input.

The selected route is `POST /v1/oauth-server/session-token`. It does not add
a grant or metadata to `/oauth2/token`. Unselected deployments have no private
route or OpenAPI operation. To reproduce the native/HTTPS journey, set the
disposable PostgreSQL environment below and run:

```sh
GOWORK=off go test -mod=readonly -race -tags=integration,oauthflow \
  -run '^TestNativeSessionAccessHTTPCommitsJWTOnceAndRetriesOnlyMetadata$' .
```

The test obtains the browser cookie through the real password flow and uses
the public native proof, consent, signing and verification owners. It checks
a first response with a usable JWT and a retry carrying only completion. The
route is a selectable consumer feature, not part of Reference's default graph.

## Verification and ownership

Integration tests are explicitly tagged `integration,oauthflow`; the base
migration test uses `integration`. Explicitly opt into a task-owned disposable
PostgreSQL18 loopback cluster with `OAUTH_POSTGRES_TEST_DSN` and its exact
`OAUTH_POSTGRES_TEST_DATA_DIRECTORY`. Tests create/drop only private databases.
The full consumer also requires all audit roles absent before installation and
removes only roles proven task-created and unused after private DB cleanup.
Never point these fixtures at production or a shared user-owned cluster.

The consumer performs real signup, confirmed email, password sign-in, consent,
code exchange, refresh and revocation. Fault tests withhold actual PostgreSQL
COMMIT acknowledgements and check native reconciliation, not fabricated
outcomes. Contention races real consumption; credential withdrawal uses real
password reauthentication/replacement; browser withdrawal uses the session owner.

The application owns pool/key lifetime, migrations, endpoint rate limits and
transport. Operations are context-bounded. Immutable instances support
concurrent calls with invocation-local participants and serial Work lifetimes.
There is no background cleanup, private coordinator, second command journal,
resource verifier or replacement local-session issuer.

`Config.Protocol.OwningClientIntrospection=true` separately selects read-only
RFC7662 introspection through both Service and Store. It requires the owning
confidential client's actual Basic secret before any token lookup. Current
primary OAuth state and original directory/user/identifier/password-credential/
authorization expectations are checked without copying source-owner SQL or
opening a private transaction. Ordinary browser signout alone does not revoke approved
grants. Unknown, inactive, expired, foreign and withdrawn tokens return only
`Active=false`; unavailable authority and cancellation return zero metadata plus
a redacted error. No cache, renewable validity evidence or HTTP route is added.

Optional `Config.RPInitiatedLogout` selects a distinct exact-source termination
through the existing session owner's effect in the same OAuth Work. Append
`EndSessionMigrationSource` after installed signing history and install the
session owner's `OIDCEndSessionMigrationSource` after its single-session history.
Use matching public kernel/session-owner dependencies and replace all unaware
readers/writers before enabling. This explicit purpose, unlike ordinary signout,
withdraws that source's refresh/UserInfo/resource authority. No grant fanout or
private session/revocation engine is introduced. See the [selected logout
profile](../docs/selected-oidc-profile.md#native-rp-initiated-logout) for hint
association, historical recovery, redirect registration and rollback constraints.

## Optional native device authorization

Import `github.com/faustbrian/go-oauth-server/postgres/device` explicitly.
`devicepostgres.NewStore(base, devicepostgres.Config{...})` selects the
unbound OAuth-only RFC 8628 consumer documented in the [`device`
protocol module](../device/README.md). It uses the existing base coordinator
and grant authority. Ordinary `postgres.NewStore` and `postgres.NewService`
import no device implementation and need no device policy, keys or schema.

Before selecting this profile, install the existing rate-limit owner migration
and append `devicepostgres.MigrationSource` after ordinary OAuth/consent history. This
first forward history excludes installed workload and silent-OIDC artifact
variants; the separate explicit coexistence profile below supports one complete
populated history without changing that original migration. Stop writers for
the schema change, replace unaware writers before
activation, and retain the original shared coordinator/recovery and lookup-key
versions. There is no down migration or automatic background cleanup. Device
expiry and terminal recovery records must not be deleted while original
command recovery can still reference them.

The registered client's `DeviceAuthorization` flag defaults to false and enters
the actual native authority fingerprint when selected. Public and Basic client
authentication remain independent of actual reviewing-session/CSRF admission.
The native owner retains the original approved human source separately from
the polling client actor and fences current authority before the sole atomic
root-owned token winner. A complete verification URI is not approval.

### Populated workload/OIDC/exchange coexistence

`devicepostgres.CompositionMigrationSource` selects a distinct immutable forward profile
for a database whose exact installed OAuth history is, in order:

1. `MigrationSource`;
2. `ConsentMigrationSource`;
3. `WorkloadMigrationSource`;
4. `SigningMigrationSource`;
5. `ConsentExpiryMigrationSource`;
6. `WorkloadExchangeMigrationSource`.

Preserve every original version, schema and SQL checksum in `Base`. Reserve two
unused successor versions for `Version` and `Version+1`, then pass the source to
the existing migration runner in the **same OAuth history namespace**:

```go
selected := devicepostgres.CompositionMigrationSource{
    Base: installedOAuthHistory, Schema: "oauth_store", Version: nextVersion,
}
```

The source verifies that exact canonical prefix before returning history; it
does not recognize databases by inspecting or adopting existing tables. Missing,
modified, reordered, unknown-extra and already-device histories are rejected.
Other orders and managed/pairwise/logout/human-delegation combinations are not
selected by this finite profile. Ordinary OAuth bootstrap is unchanged and
does not require any device history or child module. Do not wrap an already
installed original `devicepostgres.MigrationSource` or rewrite published SQL to convert
between profiles.

Use a distinct OAuth-only registered device client alongside the OIDC and
workload clients. The device client's entire registered scope catalog must be
OAuth-only: polling authenticates it without accepting a scope override. This
composition does not add OIDC-device issuance or workload device grants.

**Rollout:** pause OAuth writers, take a backup, and install both successor
steps before constructing/activating the device owner. The first creates empty
device tables and their indexes, adds device columns, and replaces only the
typed artifact parent constraint with the strict union of ordinary interaction,
workload root, silent-code and device access/refresh roots. Delegated workload
children still require parents; device markers cannot relabel workload or
silent-code rows. Existing grant, tenant, subject, consent, typed-root and
exchange-shape constraints stay installed. No existing row is backfilled with
device authority, no token is rotated, and no new identity/session owner is
introduced.

Adding the stored generated origin column rewrites the populated artifacts
table and rebuilds its indexes under `ACCESS EXCLUSIVE`; reserve table/index/WAL
headroom and a read/write-blocking maintenance window. This is not an online or
large-table zero-downtime claim. Each transactional step sets `lock_timeout=1s`
and `statement_timeout=5s`; failure rolls back that step rather than waiting
indefinitely. A table too large for that bounded window requires a separately
planned rollout, not removing the timeouts. New checks and the device-origin FK
are installed `NOT VALID` while enforcing new writes. The second transaction
validates them under PostgreSQL's validation locks and scans the original table;
it must finish before capability selection. The new-table indexes cannot block
existing writers. No data backfill or query-performance change is included.

A failed installation leaves no partial tables/columns; after resolving the
reported obstruction, rerun the same source. If installation committed but
validation failed, keep device operations disabled and rerun to resume the
original validation step. Replaying a completed source does no work and retains
all predecessor checksums. Replace unaware binaries before enabling device
operations. To withdraw device capability, stop selecting the device owner;
retain its schema, terminal state and original recovery custody. No down
migration or rollback to pre-coexistence writers is supported after activation.

The native consumer
`TestNativeDeviceCompositionPopulatedWorkloadSilentExchangeHistory` populates
real password/session, explicit OIDC/S256, silent-code, Basic workload and
restricted-exchange authority before upgrading. It then uses genuine session
inspection, explicit user-code/origin/CSRF approval, device polling, resource
access and refresh, while retaining old token authority. Companion cases cover
strict root/tenant/subject rejection, bounded installation-lock rollback and
replay, consent withdrawal, and lost-COMMIT metadata-only recovery. These are
native public-API checks, not HTTP/reference integration or full device/unit
release qualification.

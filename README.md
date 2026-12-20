# go-oauth-server

Experimental authorization-code/S256 OAuth protocol contracts
for configured platform-owned public and Basic-authenticated confidential web clients and genuine password
single-factor user sessions, plus explicitly configured workload client-credentials access.
This is not a complete OAuth/OIDC provider or a
stable released API.

`ResourceVerificationConfig.Cache` optionally selects bounded process-local
positive decisions for the native human and modern organization opaque-access
verifiers. Their decisions never share a cache. Leave the zero policy for
strict per-request primary checks. Set `Capacity` (1..4096),
`ClockUncertainty` and `DecisionRaceBudget`; the two positive deployment bounds
plus `MaximumDuration` must total no more than ten seconds. Still-valid exact
credential/scope decisions require no central lookup, retain the earliest
original twenty-second evidence deadline and all token/credential expiry clips,
and never authorize issuance or lineage changes. Expired evidence refreshes
synchronously or denies, including during an outage. No invalidation service,
JWT or workload projection cache is selected.

The separate [USER API-key exchange profile](docs/api-key-exchange.md)
lets a configured owning Basic client obtain narrower opaque access from an
actual modern key or an explicitly selected imported bare SHA-256 key.
Modern remains the default. The key actor, USER subject and Basic caller stay distinct;
matching native source composition, forward history and explicit bootstrap are
required. No HTTP, organization or JWT profile is selected.

Transport integrations can explicitly select
`Service.ExchangeModernUserAPIKeyAccess` after checking
`ModernUserAPIKeyExchangeEnabled`. This narrow entry point accepts modern USER
keys and their opaque access descendants only from configured API-key clients,
using the same native authentication, lineage, storage and recovery as `Token`.
It excludes legacy configuration and does not infer a grant from discovery.
For retryable ingress use `ExchangeModernUserAPIKeyAccessKeyed` and check
`ModernUserAPIKeyExchangeRecoveryEnabled`. Send the same operation key and
request after uncertainty. A committed replay describes the original result
without revealing its token again; a changed request cannot reuse the key.

Legacy USER exchange has its own `LegacyUserAPIKeyExchangeEnabled` selection.
For retryable ingress, require `LegacyUserAPIKeyExchangeRecoveryEnabled` and
call `ExchangeLegacyUserAPIKeyAccessKeyed` with the original operation key.
The protocol retains the existing bare-key bounds and exact bytes. The
configured native owner authenticates the Basic client and owns lineage and
recovery; an exact committed retry returns metadata only. This selection is
separate from modern USER and organization API keys and installs no HTTP route.

The separate [organization API-key profile](docs/organization-api-key-exchange.md)
selects one fixed organization and modern native source through additive native
constructors. Its typed `OrganizationResourceVerifier` admits actual opaque
access while keeping organization owner, API-key actor and Basic caller distinct.
Creator removal does not revoke integration authority; current root/parent/owner
withdrawal does. Existing USER configuration/principal shapes stay unchanged.
An ingress for this profile selects `ModernOrganizationAPIKeyExchangeEnabled`
and calls `ExchangeModernOrganizationAPIKeyAccess`. Use the separate
`ModernOrganizationAPIKeyExchangeRecoveryEnabled` check and keyed method for
original-request recovery. Committed replay never rediscloses tokens; a changed
request cannot reuse the original key.

`UserAPIKeyResourceVerifier` separately admits actual opaque access exchanged
from modern USER-owned keys, including bounded access descendants. Its typed
principal keeps the USER owner, API-key actor and Basic client distinct; it
does not turn a key into a human session. Use the matching native constructor
with existing modern USER exchange configuration. Strict reads are the default;
explicit `ResourceCachePolicy` reuse retains the original earliest cutoff.
`NewLegacyUserAPIKeyResourceVerifier` separately selects the existing verify-only
legacy USER source, including imported keys with genuinely absent expiry. It
uses the same native token/current-owner/lineage checks and typed principal;
neither finite OAuth expiry nor the original evidence deadline is removed.
The modern constructor never selects legacy verification or accepts missing
credential expiry. No algorithm fallback or new-key legacy issuance is enabled.

The optional [restricted workload exchange profile](docs/workload-exchange.md)
uses the standard RFC 8693 grant at `Service.Token`. It is distinct from private
session exchange and does not enable customer, API-key or organization delegation.
The strict workload resource verifier requires a trusted native reader for the
original opaque token and current authority. Its scope-bound machine principal
does not authenticate a human or choose a tenant on the caller's behalf.
The default verifier reads current authority on every decision. The separate
`NewCachedWorkloadResourceVerifier` explicitly allows bounded process-local
reuse for the same token and scope. It retains the original evidence deadline
and never falls back to expired authority when the reader is unavailable.

The separate [human code-access exchange profile](docs/human-code-exchange.md)
lets an explicitly selected configured Basic web client narrow its genuine
password-session/S256 access source. It preserves existing human/consent authority
and adds no API-key, organization, JWT/cache or HTTP composition profile.

The optional [OIDC child](oidc/README.md) selects public or registered pairwise
subjects (single-host or validated HTTPS sector URI) for ES256 code flow
through the same native password-session/consent authority. Its
[finite profile](docs/selected-oidc-profile.md) explains composition and remaining
full-goal work; existing OAuth-only configuration remains unchanged.
The child separately opts into consented email UserInfo; openid-only remains
the default and email never expands the ID token.

The root package owns bounded protocol parsing, exact HTTPS redirect/issuer/
resource policy, explicit consent and scope ceilings. The optional
[PostgreSQL adapter](postgres/README.md) implements the durable flow using the
existing identity coordinator, current primary authorities, counters, audit and
lifecycle owners. Applications supply configuration, not a domain store or
replacement authentication engine.

## Public surface

- `ParseAuthorizationQuery` and `ParseTokenForm` bound and discriminate input
  before credential work. Parsing authenticates nothing.
- `ParseTokenFormWithClientAuthentication` and `ParseRevocationForm` enforce
  exclusive public-none or confidential-Basic credential channels. Configure
  each confidential client's startup-only `ClientSecretVerifier` from a borrowed
  `password.Secret`, then destroy that startup secret.
- `ParseAPIKeyExchangeForm` is the additive explicitly configured API-key parser.
  `APIKeyExchangePolicy.LegacySHA256` selects bounded unchanged historical bare
  bytes; the generic parser and omitted-zero modern policy stay unchanged.
- `Service.AuthenticateClient` performs bounded current-client admission through
  those same configured or native registry authenticators before transport
  policy such as an authenticated-client rate bucket. It performs no durable
  token/revocation operation and returns no proof or lease. Success cannot
  replace the later protocol and native current-authority checks.
- `Service.Authorize` admits a genuine current browser and returns an opaque
  consent interaction, never a code before consent. Explicitly selected OIDC
  `prompt=none` can reuse an original unexpired approval for a fresh code without
  an interaction; it cannot create or renew consent.
  Exact `prompt=consent` forces a new protected approval despite reusable consent;
  it does not itself force new authentication or renew original deadlines.
- `Service.Continue` checks the exact original browser, synchronizer, issuer
  origin and non-expanding scopes before a one-use code response or denial.
- `Service.Token` exchanges an exact client/redirect/S256 code or rotates a
  refresh token. Reused parents revoke their related family. A client with an
  explicit immutable `Workload` instead selects Basic-only `client_credentials`,
  bound to its startup tenant, service-account identity, scopes and resource;
  it produces access only, never a human session, consent or refresh token.
- `Service.Revoke` handles owning-client token possession. Unknown and foreign
  tokens are indistinguishable no-ops; access revocation is narrower than
  refresh-family revocation.
- Optional `Service.EndSession` composes native RP-initiated logout through the
  OIDC child and existing session owner. Client `PostLogoutRedirects` are exact
  independent registrations, never authorization callbacks. See the selected
  [logout profile](docs/selected-oidc-profile.md#native-rp-initiated-logout) for
  required migrations, issued-hint custody and metadata-only recovery.
- `Service.Introspect` is disabled by default. Explicit
  `OwningClientIntrospection` selects separately authenticated confidential
  clients inspecting only their own actual opaque access/refresh tokens.
  Public client ID or inspected-token possession alone never authorizes lookup.
- `ResourceVerifier.Verify` separately admits only opaque human access tokens
  for one trusted configured tenant/client/version/issuer/resource/scope policy.
  Its opaque result's `RequireScope` checks the demanded OAuth scope and original
  deadline before a selected resource read; it is not business authorization or
  an RFC7662 `Active` wrapper. Use the matching native `NewResourceVerifier`.
- `NewHumanMembershipResourceVerifier` separately requires a trusted reader's
  current membership evidence for the same human subject and selected
  organization. Its bounded cache preserves the earliest original deadline
  from access and membership. It does not select native membership-bearing
  issuance or turn organization-owned keys into creator-owned credentials.
- `UserAPIKeyResourceVerifier.Verify` admits opaque USER-key access with
  distinct tagged owner, API-key actor, caller and exact root/parent lineage.
  `RequireScope` retains one selected scope and original freshness; it is not
  human authentication or application business authorization. Session,
  organization and JWT profiles remain separate; imported legacy USER keys
  require the separately named legacy constructor and matching native source.
- `OrganizationResourceVerifier.Verify` separately admits opaque modern-key
  organization access under exact trusted tenant/organization/client/resource
  bindings. Its typed read-only principal retains the original scope/freshness;
  a selected cache also retains the original organization/key/caller and
  root/parent lineage. `RequireScope` is not application business policy.
  Organization introspection metadata omits `sub` rather than inventing a USER.
- `Service.ConsentGet/List/Delete` use genuine current own-session custody.
  Deletion additionally requires recent original authentication, issuer origin
  and same-browser CSRF; native consent-root withdrawal denies associated
  code/access/refresh authority without unbounded grant fanout.
- `Service.ConsentUpdate` separately selects optional `ConsentUpdater` support
  for a nonempty strict scope subset of the same own consent. Exact consent and
  client versions, resource, original fresh password session, issuer origin,
  same-browser CSRF and a native request key are required. Success invalidates
  every old-generation descendant; newly approved narrowed authorization is
  needed to obtain new tokens. Existing `ConsentManager` implementations do not
  acquire a new mandatory method.
- `Service.ClientCreate/Delete` optionally manage one immutable platform-owned
  public (`Public=true`, `none`) or confidential (`Public=false`, Basic) class
  through `Config.ManagedClients` and matching native
  `CurrentClientRegistry`. Genuine fresh password-session custody, exact current
  platform-management policy, origin/CSRF and native request keys are required;
  configuring the owner does not authorize a manager. Creation allocates a
  reserved `managed.` ID. Only confidential creation reveals a random secret,
  once after known commitment; public creation never generates or reveals one.
  Public creation requires `ManagedClientPolicy.PublicClients` and matching
  native `PublicClients` activation and its
  forward schema; unchanged confidential-only deployments need neither.
  Separately selecting `ManagedClientPolicy.PublicOIDC` permits exactly
  `Public=true`, browser-only, `openid`-alone registrations with the existing
  default public subject. Configure `OIDCScopes` containing `openid` and use
  the actual composed OIDC service for creation, safe reads, authorization and
  token issuance. Trusted `UserInfoSource` remains usable through the original
  core passed to the actual child before composition.
  `UserInfoSourceByBearer` requires an explicitly capable native
  `BearerUserInfoReader` and an opaque access token, not a caller-supplied
  client ID. Its native owner can use `UserInfoLookupDigest` to locate the
  original client, then must perform the existing client-bound authority
  checks. The core retains the original native expiry without renewal.
  The OAuth-only managed `Scopes` ceiling stays unchanged. This selector adds
  no confidential OIDC, pairwise subjects, extra identity scopes, device flow
  or managed metadata replacement/secret rotation. Use matching native support;
  core selection alone supplies neither persistence nor signing.
  To separately select public account-claim scopes, set
  `ManagedClientPolicy.PublicOIDCScopes` to an exact ceiling containing `openid`
  and only the desired `profile`, `email` and `phone` additions. This copied,
  canonical ceiling applies only to public browser/default-subject registrations;
  nil leaves `PublicOIDC` exactly openid-only. It neither changes the OAuth
  `Scopes` ceiling nor enables confidential/pairwise claims, device, address,
  offline access or custom fields. Retain the genuine configured-client catalog.
  The existing OIDC child and native primary profile/identifier owners still
  determine consented UserInfo claims; ID tokens stay minimized. Matching native
  managed-claims composition and actual consumer acceptance remain pending;
  this root prerequisite alone does not deliver that journey.
  Explicit consent/refresh narrowing that retains an OIDC scope must retain
  `openid`; incomplete selections return `ErrInvalidScope` before reaching the
  consuming adapter. Native owners must check inherited scope selections too.
  Pure OAuth narrowing, including an existing static grant retaining only
  `identity:read`, does not acquire an `openid` requirement.
  Independently select `ManagedClientPolicy.ConfidentialOIDC` for the same
  minimal browser/default-subject `openid` profile with `Public=false` and
  existing `client_secret_basic` custody. It requires the configured OIDC scope
  and composed extension, not `PublicClients` or `PublicOIDC`. Adopt matching
  native support before selection; existing confidential rotation history and
  signing history remain their separate prerequisites. Confidential rotation
  retains its existing grant invalidation and fresh-authorization rules.
  Neither selector alone permits pairwise/additional claims, managed OIDC metadata
  replacement or device flow; turning one on does not select the other class.
  For default-subject confidential browser clients, separately set
  `ManagedClientPolicy.ConfidentialOIDCScopes` to an exact `openid`/`profile`
  ceiling, with `ConfidentialOIDC`, matching `OIDCScopes` and the actual
  profile-enabled child/native composition. Nil preserves openid-only admission
  and original policy bytes. Current consented display name is UserInfo-only;
  absent or unconsented names are omitted and ID tokens remain minimized.
  Creation still reveals the Basic secret only once after known commitment;
  safe get/list and original retry/recovery never return it. This ceiling
  selects no public claims, pairwise claims, other claims or metadata updates.
  See the [confidential name profile](docs/selected-oidc-profile.md#optional-managed-confidential-profile-registration).
  Alternatively set `ConfidentialOIDCScopes` to `openid` and `email`, with
  matching `OIDCScopes` and the real child `EmailUserInfo` option. Native current
  identifier/verification custody supplies consented `email`/`email_verified`
  through UserInfo only; openid-only consent omits both and ID tokens remain
  minimized. The exact ceiling admits at most one claim scope: combined
  profile/email, phone and other additions stay unselected. Original Basic
  reveal-once creation, safe metadata and keyed retry/recovery are unchanged.
  See the [confidential email profile](docs/selected-oidc-profile.md#optional-managed-confidential-email-registration).
  To select confidential single-host pairwise registration, additionally supply
  an exact trusted `ManagedClientPolicy.PairwiseRegistrations` ceiling built
  with `NewOIDCSubjectRegistration`, and select one member through
  `ClientManagementRequest.SubjectRegistration`. Every redirect must use that
  registered sector host. Nil preserves default public subjects. The ceiling
  grants no manager authority and contains no key material; the existing OIDC
  `SubjectPolicy` and native encrypted key installation, activation and stable
  binding owners remain required. Use matching native support before selection.
  Updated adapters explicitly consume `ValidatePairwiseClientManagementRequest`;
  the original validator rejects non-nil subject registrations so older writers
  cannot silently commit a default-subject client instead.
  Root support for managed-public pairwise additionally requires the separate
  exact `ManagedClientPolicy.PublicPairwiseRegistrations` ceiling and both
  `PublicClients` and `PublicOIDC`; the confidential ceiling never selects it.
  Matching [native public-pairwise support](postgres/README.md#optional-public-single-host-managed-pairwise-subjects)
  composes encrypted subject custody and stable bindings without a confidential
  or static client; root selection alone does not deliver that journey. Sector-identifier
  URI and additional pairwise claims remain unselected. Pairwise creation alone
  does not enable metadata replacement. Safe
  metadata returns independent copies of this nonsecret registration, never
  derivation or wrapping keys.
  Existing warm services resolve actual registry status on every
  call; terminal deletion denies all descendants without token fanout.
  Selected OAuth discovery includes the managed human-web/Basic capability,
  including when no static confidential registration exists.
- `Service.ClientRotateSecret` optionally rotates that confidential class using
  the same exact manager/CSRF authority and keyed original recovery. Explicit
  overlap is 0..24h at microsecond precision; the successor is revealed once.
  Rotation advances actual client authority and invalidates every earlier
  code/access/refresh/grant/consent. New explicit authorization is required even
  during overlap; only the immediately preceding Basic secret can authenticate
  those new grants, until its original exclusive expiry. Static clients are
  unchanged. See the native forward-migration and fleet adoption requirements.
- `Service.ClientGet/List` optionally read safe active managed-client metadata
  through `ClientReader`. A fresh service can discover current IDs/versions for
  the existing rotation/deletion calls without retaining creation responses.
  Reads require an actual current password session and exact platform policy,
  not mutation-only password freshness or CSRF. List limits are 1..100, with
  actor/tenant/owner/limit/configuration-bound cursors; no
  static/deleted client, secret, digest or encrypted preparation is returned.
  Pages are snapshots, not permission or mutation-version leases.
- `Service.ClientUpdate` optionally replaces the complete redirect/scope sets of
  one exact discovered managed browser client/version within fixed
  configured ceilings. Existing fresh manager, origin/CSRF and request-key
  authority remain required. Every commit advances registration authority and
  invalidates old consent/grants, including a replacement with identical sets.
  ID/owner/resource/method and both secret generations/overlap expiry are
  unchanged; unchanged Basic requires NEW explicit consent/code/S256 afterward.
  Set `Management.Public` to the discovered immutable class; `true` requires
  `PublicClients` and retains `none` authentication without generating a secret.
  This precondition cannot convert a public client to confidential or vice versa.
  Matching native forward history and compatible-fleet activation are required.
  `ManagedClientPolicy.PublicOIDCUpdates` separately selects existing public,
  default-subject, `openid`-only browser clients. It requires `PublicClients`,
  `PublicOIDC`, and actual OIDC composition; creation enablement alone never
  authorizes replacement. Send `Scopes: []string{"openid"}` with complete
  registered redirect/post-logout replacements. No OIDC/OAuth conversion,
  pairwise/claims/device/confidential/workload OIDC update is selected. Ordinary
  OAuth updates retain their existing behavior, including stored device flags.
  The default subject, owner, resource, none authentication and null secret
  custody remain unchanged; new-version explicit consent/S256 is required.
  Independently select `ManagedClientPolicy.ConfidentialOIDCUpdates` with
  `ConfidentialOIDC` for existing Basic/default-subject/`openid`-only clients.
  Keep `Management.Public=false`, complete redirects/post-logout replacements
  and `Scopes: []string{"openid"}`. The composed OIDC owner and existing native
  update/rotation histories remain required, not public-client support. Basic
  digest generations, overlap custody and default subject are unchanged; only
  registration authority advances. Original client credentials authenticate
  fresh S256/explicit consent, never the old consent/grants/UserInfo access.
  `ManagedClientPolicy.ConfidentialPairwiseUpdates` separately extends that
  operation to already-supported confidential single-host pairwise clients.
  It requires `ConfidentialOIDCUpdates` and the existing exact
  `PairwiseRegistrations` ceiling. No request subject edit is accepted; original
  subject registration/key/sector is retained and every replacement redirect
  must still use that registered sector. Existing public pairwise stays excluded.
  `ManagedClientPolicy.PublicOIDCClaimsUpdates` separately permits existing
  public/default-subject claims clients within `PublicOIDCScopes`, including
  narrowing the complete scope set while retaining `openid`. It requires
  `PublicOIDCUpdates` and that explicit existing claims ceiling; it never selects
  confidential claims. `ManagedClientPolicy.ConfidentialOIDCClaimsUpdates`
  separately permits default-subject Basic browser replacements within the
  existing `ConfidentialOIDCScopes` ceiling (openid plus email or profile).
  It requires `ConfidentialOIDCUpdates`, preserves Basic secret generations and
  does not select pairwise, device or public-client claims. Scope changes still
  retire old consent and grants; fresh S256/explicit consent uses the original
  Basic credential. Omitted-zero selectors preserve old permissions and
  policy bytes. Current manager/CSRF/key/version, original recovery and fresh
  consent/S256 remain required; class/authentication/subject policy never convert.
- `Service.DiscoveryOauth` returns OAuth-only RFC8414 metadata when explicitly
  selected by `Config.Discovery`. Trusted issuer-origin endpoint configuration
  and actual configured clients determine grants, authentication methods, S256,
  scopes and optional owning-client introspection. It registers no HTTP route.

This root prerequisite alone does not supply durable execution. The selected
native composition uses `oauthpostgres.NewService(pool, config, keys)` and is
provided by the optional native module consuming this public core. Its
[consumer proof](postgres/flow_integration_test.go) starts
with actual signup, registration confirmation and password sign-in. The
[selected contract](docs/selected-profile.md) defines that integration boundary.

## Transport and custody

Applications own TLS, routing, browser UI, cookies, trusted network attribution,
endpoint rate limits and response encoding. No HTTP routes are registered here.
Supply `TokenRequest.Network` from the trusted
transport after parsing; the OAuth form cannot provide it. Untrusted headers
cannot establish network attribution without the transport owner's policy.

Requests borrow credential strings until their bounded call returns. Tokens
have explicit reveal-once custody; copies cannot restore delivery permission or
durable one-use authority. Never log or implicitly serialize requests, token
results, cookies, synchronizers, verifiers, codes or bearer values. Deliver only
fresh known-committed output. Unknown/historical results contain no credential.

All external operations require a non-nil context and honor earlier deadlines.
Immutable services support concurrent calls; borrowed pools, clocks, policy and
key providers must remain alive and concurrency-safe. The packages start no
background work and own no pool or process shutdown.

## Adoption boundary

Public clients with method `none` and configured confidential clients with
`client_secret_basic`, exact HTTPS callbacks, OAuth-only scopes,
opaque access tokens of at most five minutes and rotating opaque refresh tokens
are selected. Each statically configured confidential client uses one fixed random 32-byte startup
secret; changes require a new client version and retiring old service instances.
This is not hot rotation or fleet-wide client/secret revocation. Optional workload
issuance requires the native forward migration and actual directory/workload
authorization owners; workload-only composition needs no session configuration.
Core policy alone does not make an older native adapter workload-capable: adopt
an adapter version pinned to this workload-capable core and install its forward
migration before enabling that profile. Local paired-source development does
not establish canonical public-module installability.
Own-consent management similarly requires a matching native version implementing
`ConsentManager`, its forward `ConsentMigrationSource`, and explicit
`ConsentManagement` selection. Retire old/unselected accepting instances before
activation; a new core alone cannot add these fences to an older adapter.
Narrowing additionally requires native `ConsentNarrowing`, its configured kernel
request-key owner/history and an explicit application permission for
`identity.oauth-server.consent-update`. A request key is retry correlation,
never authentication. See the native adoption and recovery requirements before
enabling this separate profile.
Device authorization is separately selected through the
[`device` child](device/README.md) and the native adapter's optional factory.
Only clients with explicit `DeviceAuthorization` permission can use it; default
registration and base OAuth bootstrap remain unchanged. The first native
profile is unbound OAuth-only issuance reviewed by a recent authenticated
password human. It provides no device UI or HTTP/reference routes and does not
by itself establish complete device milestone qualification.

Beyond the explicitly documented opt-in profiles, general organization
delegation, resource-server policy and positive-cache composition remain
unsupported. The separately selected [direct access-only resource profile](docs/selected-resource-profile.md)
adds no transport, JWT or remote introspection endpoint. No vendor authorization
engine is embedded.

See the [selected contract](docs/selected-profile.md),
[security model](docs/security.md) and [changelog](CHANGELOG.md).
The complete [repository goal](docs/goal.md) remains broader than this profile.

See [contributing](CONTRIBUTING.md) for the bounded structural/security checks
and the selected runtime checks used by CI.

## License

MIT. See [LICENSE](LICENSE).

Continue with the [documentation index](docs/README.md).

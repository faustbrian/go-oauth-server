# Changelog

## Unreleased

- Managed client registration, reads, updates, deletion and secret rotation
  admit a password session that completed TOTP, OTP or a security key, beside
  a single-factor password session. The sensitive 15-minute age still applies
  to the password proof; recovery-code, organization and passkey sessions are
  still refused.

- Authorize and continue answer a genuine password session completed with a
  recovery code with `login_required` instead of refusing it: the session is
  valid but below the factor policy, so the browser must sign in again with
  an enrolled factor. Organization and passkey sessions are still refused.

- Authorize and continue admit a password session that completed TOTP, OTP
  or a security key, as well as a single-factor password session.
  Recovery-code, passkey and organization sessions are still refused.
  Add `OIDCClaimsInput.AMR`, the original session's sorted RFC 8176 methods.
  Empty means a single-factor password session.

- Add `SigningAuthority.MaximumTTL`, so a composition can refuse an issuer
  whose access lifetime exceeds what its authority may sign.

- Add the optional `OIDCAccessSubject` extension capability and
  `TokenCommand.AccessSubject`: every token grant carries the composed OIDC
  extension's access-token subject projection, the same one as the ID token
  sub, so access token, ID token and UserInfo subjects agree.

- Add `SigningAuthority.ActiveKeyID`, the kid this process signs with or ""
  without active custody, so a composition can refuse readiness when the
  durable selection names a key the process cannot sign with.

- Add `JWKS` and `SigningService.JWKS`, the published key-set document an
  OAuth-only JWKS route serves for JWT access. It is the same projection the
  OIDC child serves, byte for byte.

- In the JWT access profile, revocation (form and service) and both
  UserInfo reads admit a compact access JWT besides the opaque form, and
  so does an RFC 8693 access subject; the opaque profile still refuses it.

- Breaking: `Config.AccessFormat` is required. Select `AccessFormatOpaque` to
  keep today's opaque access tokens, or `AccessFormatJWT` for RFC 9068 ES256
  access tokens (typ `at+jwt`). Add `AccessJWTClaims`,
  `SigningService.SignAccessJWT` and `VerifyAccessJWT`; signing reserves the
  key until the token expires, and verification rejects ID tokens and
  session-access JWTs but checks neither iss, aud nor exp; the consuming
  lookup compares those and reads the durable grant. `sub` is required;
  `ClientSubject` gives grants without a user a namespaced subject, any
  other `client:` subject is refused, and every other subject must be an
  identifier. An
  expiry past the signer's bound is refused before any key reservation.
  `DiscoveryConfig.JWKSURI` is required exactly for JWT access and is
  returned beside the metadata, never inside it: serve
  `DiscoveryOauthResult.Document()` on an OAuth-only RFC 8414 route; the
  OIDC projection stays the single `jwks_uri` owner and must match it.
  `TokenScope.Format` and `JWTUserInfoLookupDigest` digest the durable
  identity (jti) of a JWT access token in its own domain, so a jti never
  matches an opaque access lookup. Native issuance and lookups follow in
  the postgres module.

- Add `ResourceVerifier.ResourceChallenge` and `ErrMissingResourceToken`. A
  failed protected request maps to its RFC 6750 Bearer challenge (401 for a
  missing or invalid token, 403 with the demanded scope for insufficient
  scope) carrying the RFC 9728 `resource_metadata` pointer from the
  verifier's own canonical resource. A demand outside the verifier's scope
  catalog, unavailable and context failures get no challenge. The
  session-access verifier's challenges omit the pointer.

- Add RFC 9728 protected-resource metadata. `ResourceVerifier` projects
  `ProtectedResourceMetadata` from the single-client policy it enforces: exact
  resource origin, issuer, sorted scope catalog and the Authorization header
  bearer method. The session-access verifier refuses, since its tokens do not
  come from that authorization server.
- `ResourceVerificationConfig.Validated` now rejects a non-canonical resource
  origin (an uppercase host or an explicit `:443`). This applies to every
  verifier built from it, including the session-access, user API key,
  organization and membership verifiers, not only to RFC 9728 metadata.

- Add explicit root public pairwise client metadata replacement, preserving the
  original subject registration, public none authentication and no-secret class.
  Matching native persistence remains a separately selected consumer profile.

- Add explicitly selected, purpose-separated authorization prelogin context
  and original-flow cookie composition through the existing signer and issuer.
  See [authorization prelogin](AUTHORIZATION_PRELOGIN.md); legacy authorization
  remains unchanged and native completion owns atomic use.

- Admit selected default-subject positive-age account choice with the original
  freshness deadline and retained protocol custody.

- Preserve the selected default-subject `select_account` with `max_age=0`
  continuation and independently borrowed genuine selected-account reauthentication.

- Permit the selected native pairwise account-choice profile while retaining
  original protocol custody, explicit browser choice and unsupported-age denial.

- Add explicit standalone OIDC account selection from the original pending
  authorization. Require genuine native browser selection; unsupported prompt
  combinations, maximum age and pairwise selection remain closed.

- Preserve the selected combined OIDC login/consent prompt set through the
  original authorization and reject adapters that omit either requirement.

- Add a restrictive expected issuance binding to device execution for a single
  known noncommitted code-collision retry. It grants no authorization or
  permission to recover an unknown or committed result.

- Admit the explicitly configured confidential `openid phone` registration
  ceiling while keeping confidential phone metadata replacement unselected.

- Opt into confidential default-subject OIDC client metadata updates within
  the existing email/profile scope ceiling, retaining Basic secret custody,
  current management authorization and invalidation of prior consent/grants.

- Run CI with this repository's own `scripts/check.sh` and standard tools
  pinned in `tools/go.mod`: `go vet`, tests for every module, glippy,
  govulncheck and gitleaks. The repository no longer depends on
  go-library-tools; `.golib.yaml`, `modules.json`, `packages.json`, the golib
  Makefile, the documentation-health workflow and the cspell setup are
  removed.
- Admit pure OAuth authorization for configured confidential human code
  sources through an explicit selector. Retain native session and consent
  handling and leave ordinary and managed OIDC authorization unchanged.

- Add a human-only opaque-access exchange entrypoint and nil-safe startup
  selection query for opt-in transports. Reuse existing human-code policy and
  native effects; leave workload, API-key and ordinary grants unselected.

- Read a managed client's identifier and public/confidential class from a
  current tenant session without requiring client-management permission.
  This does not enable discovery before login or expose private registration data.

- Add opt-in human membership resource verification using exact organization,
  user and live evidence without renewing the original cache deadline.
  The explicit session-access selector accepts the existing compact JWT limit;
  the ordinary opaque-token verifier retains its original limit.

- Add explicit legacy USER API-key exchange and original-operation-key
  recovery selectors. Keep modern USER and organization profiles separate.

- Add separate modern organization API-key exchange ingress and keyed recovery.
  Preserve USER-only selectors and original USER intent bytes.

- Add opt-in bounded positive workload-decision reuse without renewing
  original evidence or changing the default strict verifier.

- Add a scope-bound workload resource principal for strict opaque-access
  verification without treating machine authority as customer delegation.

- Add an optional native bearer-only UserInfo source and purpose-separated
  locator digest. Preserve client-bound token digests and existing UserInfo
  readers; a locator never authorizes disclosure.

- Add typed original-request recovery for the selected modern USER API-key
  exchange without changing existing token request or direct command APIs.

- Add a typed modern USER API-key exchange transport entry point and explicit
  startup-selection query. Reuse existing native exchange for modern keys and
  opaque descendants; exclude legacy, human and workload client profiles.

- Extend the existing confidential OIDC scope ceiling with a separate
  default-subject Basic `openid email` selection. Safe metadata and native
  admission retain the exact class/scopes; current consented email uses the
  existing native identifier/verification and child UserInfo owners, not ID
  tokens. Preserve profile/openid defaults and secret/retry custody. Combined
  claims, phone, pairwise claims, metadata updates and new schema stay unselected.

- Add separate `ManagedClientPolicy.ConfidentialOIDCScopes` selection for
  default-subject Basic browser clients requesting `openid profile`. Preserve
  openid-only policy bytes, public claims separation and reveal-once secret
  custody. Safe metadata and native admission retain the exact bounded scopes;
  current consented name requires the existing native/child UserInfo owners.
  No additional claims, pairwise claims, metadata updates or schema are selected.

- Add an opt-in resource verifier for a native private session JWT reader.
  It keeps the original evidence deadline and the ordinary opaque verifier's
  wire limit unchanged.

- Expose the private session JWT's exact digest without spending its reveal
  permission, so the issuer can persist a keyed commitment before delivery.

- Separate the private session-access JWT signing and signature verification
  capability from ID tokens. Both retain the existing durable signing-key
  reservation and compromise authority; neither capability issues a grant.

- Use authentication v3 for session proof assurance while retaining the
  existing v2 Basic and Bearer inputs and the original fresh-proof checks.

- Expose a workload-only access exchange entry point for transports that must
  exclude human and API-key exchange even when the issuer enables them.

- Add separately named legacy USER-key resource verification through the same
  opaque principal and bounded authority/cache path. Preserve imported absent
  expiry without inventing metadata or removing finite token/evidence deadlines;
  the modern constructor still rejects absent source expiry.

- Add a separate modern USER API-key opaque-resource verifier and typed
  principal preserving USER owner, key actor, Basic caller and exact root/parent
  lineage. Strict native reads or explicit bounded cache reuse retain the
  original scope and authority cutoff without fabricating human sessions.

- Enable optional bounded positive reuse of modern organization opaque-access
  decisions, retaining exact typed owner, key actor, calling client, lineage,
  scope and original validity. Strict native verification stays the default.

- Add explicit bounded process-local positive reuse to the existing human
  opaque-access resource verifier. Default verification stays strict; warm
  exact credential/scope decisions retain their original earliest deadline,
  require no primary lookup and cannot fall back after expiry/refresh failure.
  Capacity and deployment uncertainty/race budgets are bounded.

- Add an explicitly selected modern organization-key resource verification
  contract with typed owner/API-key actor/caller/root-parent metadata and an
  opaque principal retaining original scope and freshness. Existing USER public
  shapes remain unchanged. Introspection may omit `sub` for an organization
  token without inventing a USER; malformed nonempty subjects remain invalid.

- Add an explicit legacy SHA-256 USER-key source selection and additive
  `ParseAPIKeyExchangeForm` parser for unchanged 1..4096-byte historical bare
  credentials. Other fields, Basic-only channels and default modern parsing/
  policy fingerprints are unchanged. Matching verify-only native composition is
  required; this does not enable legacy issuance or algorithm fallback.

- Add a separately selected configured-Basic modern USER API-key exchange
  profile, private source-token type and access-only narrowing/depth limits.
  Matching native source composition is required. Preserve exact nonsecret
  source/OAuth unknown-outcome correlation for metadata-only native recovery;
  keys never become human/session or workload authority.

- Add explicit `ConfidentialPairwiseUpdates` and `PublicOIDCClaimsUpdates`
  operation selections for the existing confidential pairwise and public
  account-claims client classes. Keep original subject policy/class, trusted
  sector/scope ceilings and old omitted-zero defaults. Metadata replacement
  invalidates old grants and requires fresh consent/S256; no creation class,
  subject conversion, secret custody or RFC7592 capability is added.

- Add explicit `ManagedClientPolicy.ConfidentialOIDCUpdates` for exact-version
  redirect/post-logout replacement of existing Basic/default-subject/openid-only
  browser clients. Existing management authority, digest generations and original
  recovery are retained; old consent/grants/UserInfo deny and fresh authenticated
  consent/S256 is required. Creation-only and omitted-zero defaults remain unchanged.

- Add explicit `ManagedClientPolicy.PublicOIDCUpdates` for exact-version
  redirect/post-logout replacement of existing public, default-subject,
  openid-only browser clients. Existing request/Updater ownership, current
  manager/CSRF, no-secret custody and original recovery remain unchanged; old
  consent/grants are invalidated. OIDC creation alone does not select updates,
  and default policy bytes plus other OIDC-class exclusions are preserved.

- Support owner-authorized exact-version metadata replacement for managed
  public OAuth browser clients through the existing `ClientUpdate` API.
  `Management.Public` names the expected immutable class and requires selected
  public-client support; it never converts client authentication or issues a
  secret. Existing confidential semantics and RFC7592 exclusion remain unchanged.

- Add explicit `DynamicRegistrationPolicy.ConfidentialClients` selection for
  native RFC7591 Basic browser clients. `Public=false` now admits that selected
  class and delivers one secret only on fresh known commitment; public behavior,
  default confidential denial and metadata-only original recovery remain intact.
  Matching native/kernel support and newly provisioned policy-bound initial
  custody are required. HTTP/reference and RFC7592 remain unselected.

- Add opt-in native RFC7591 public-client registration through
  `Service.DynamicRegister`, separate from human manager creation. Matching
  native storage must authenticate expiring owner/audience/version-bound initial
  custody and consume it atomically with one no-secret managed client. Protocol
  commands are server-owned and require no Idempotency-Key. Confidential DCR,
  HTTP/reference composition and every RFC7592 management surface remain later
  profiles; existing `Public=false` confidential management is unchanged.

- Expose bounded `Service.AuthenticateClient` for authenticated-client transport
  policy before durable token/revocation effects. It uses the existing static
  verifier or current managed registry and returns no reusable authority;
  final protocol/native authentication remains mandatory.

- Add an explicit exact managed-workload allowlist and create-only machine
  registration branch. Fresh authorized managers can select confidential
  access-only clients without caller-selected tenants or human actors. Native
  adapters must opt into the new validator and preserve its workload binding.
  Owner-authorized private inventory supports explicitly selected machine
  metadata; existing browser/device admission stays unchanged.

- Reject explicit consent and refresh selections that retain OIDC claim scopes
  without `openid` before delegating to a consuming adapter. Valid OIDC subsets
  retain `openid`; intentional pure OAuth narrowing stays supported. Native
  direct-store enforcement requires the matching adapter update.

- Add explicit `ManagedClientPolicy.PublicOIDCScopes` selection for managed
  public browser clients requesting `openid` plus trusted `profile`, `email`
  and/or `phone` scopes with the default subject. Nil retains openid-only
  admission; existing OAuth, confidential and pairwise policy stays unchanged.
  Matching native composition and the existing child-owned consented claim
  sources are required; root registration support does not project claims or
  select address, offline access, custom fields or metadata replacement.

- Add independent `ManagedClientPolicy.PublicPairwiseRegistrations` selection
  for secretless managed public browser clients requesting `openid` alone.
  Exact single-host registration survives creation, safe reads and authorization;
  existing public/default and confidential-only selections remain unchanged.
  Matching native key/persistence support and OIDC composition are required.
  Sector-identifier URIs, additional claims and metadata replacement remain
  unselected.

- Add an exact trusted pairwise-registration ceiling for managed confidential
  Basic/openid browser clients. Selected creation, safe reads and authorization
  preserve the immutable single-host registration; nil retains the default
  subject profile. Matching native persistence/key support and OIDC composition
  are required. This does not select managed-public pairwise, sector-identifier
  URI, additional claims or metadata replacement.

- Add independent `ManagedClientPolicy.ConfidentialOIDC` selection for managed
  Basic browser clients requesting `openid` alone with the default public
  subject. Creation, safe reads, authorization and issuance require the actual
  OIDC composition and matching native support. Existing confidential secret
  custody and rotation remain the owners; neither public-client selector,
  additional claims, pairwise subjects nor metadata replacement is enabled.

- Add explicit `ManagedClientPolicy.PublicOIDC` selection for no-secret managed
  public browser clients requesting `openid` alone with the existing default
  public subject. Creation, safe reads, authorization and token issuance require
  the composed OIDC extension and matching native support; the actual child can
  still read trusted `UserInfoSource` through its original core. OAuth scope
  ceilings and existing static/confidential profiles remain unchanged;
  additional claims, pairwise, device and confidential OIDC management are
  not selected.

- Accept explicit managed public-client creation and safe private metadata with
  registered `none` authentication. Public creation never reveals a secret;
  existing confidential Basic creation, rotation and custody stay unchanged.
  Durable public clients require matching native support and its forward schema
  activation; this core change alone does not install or select native storage.

- Add optional trusted native profile custody to OIDC UserInfo projections,
  preserving the existing four-method extension and minimized ID-token contract.
  Select matching native and child versions for consented display-name disclosure.

- Add explicit `HumanCodeExchangePolicy.AllowRefreshIssuedAccess` selection for
  human opaque access produced by native S256-derived refresh rotation. Code-only
  defaults and refresh-bearer denial remain unchanged; adopt matching native
  support and replace old writers before activating the selected profile.

- Add a separate opt-in human authorization-code access-source exchange for
  owning configured Basic web clients. Opaque descendants preserve original
  human/session/consent authority, scopes and lifetime across refresh and
  ordinary browser logout. Workload-only exchange remains unchanged; selecting
  human delegation requires matching native history and explicit client bootstrap.

- Add opt-in restricted RFC 8693 exchange for an owning Basic workload client,
  narrowing its original or delegated opaque access token without refresh,
  actor overrides or customer delegation. Native adoption requires matching
  forward lineage history; other exchange source profiles remain unselected.
  Sources remain reusable; optional trusted command metadata selects exact
  intent-bound metadata-only retries without adding a wire-protocol parameter.

- Add explicit zero-default device-authorization client permission, managed
  creation ceiling and optional native device projections for the separately
  composed RFC 8628 child. Existing mandatory Store methods and legacy default
  registration fingerprints remain unchanged; adopt matching child/native
  versions only when selecting this profile.

- Add optional native RP-initiated logout with separately registered exact
  post-logout redirects, read-only retained signing-key verification and closed
  metadata-only unknown/history results. Only the genuine issued hint's exact
  initiating session can terminate; existing Store and OIDC extension methods
  remain unchanged. Use matching child/native versions and forward histories.

- Select exact OIDC `prompt=consent` to require a new protected approval despite
  reusable consent, while retaining current-session/maximum-age policy. Fail
  closed when custom adapters skip the initial interaction; denial and unknown
  recovery never disclose code/token material. Use matching child/native versions.

- Select OIDC `prompt=none` with typed login/consent-required redirects and no
  interactive fallback. Matching native bounded explicit approval is required;
  silent issuance preserves original authority deadlines and metadata-only
  unknown/history recovery. Other prompt variants remain unselected.

- Add optional complete managed-client redirect/scope replacement under existing
  fresh manager/CSRF/keyed authority and immutable configured ceilings. Every
  commit invalidates old consent/grants but preserves Basic secret generations
  and original overlap expiry; new explicit authorization is required. Matching
  native forward history/fleet activation is necessary; Store remains compatible.

- Add optional authenticated managed-client get/list safe metadata, enabling a
  fresh manager service to discover current versions for existing mutations.
  Bounded scoped pagination excludes static/deleted clients and all secret
  custody; current reads do not require mutation-only freshness or CSRF.
  Existing mandatory Store interfaces and mutation requirements are unchanged.

- Use the patched Go 1.27.3 verification toolchain for the GO-2026-6809
  `crypto/x509` fix. Consumers must also build with a patched Go toolchain;
  the module/API minimum remains Go 1.27.0.

- Add optional managed confidential-client secret rotation with explicit 0..24h
  overlap and reveal-once successor. Rotation advances client authority: old
  code/access/refresh/grants/consent are denied and require new explicit approval.
  Predecessor Basic works only for new-version grants until its original exact
  exclusive deadline; static clients and existing Store interfaces are unchanged.

- Add optional authenticated platform-owned confidential-client creation and
  terminal deletion, leaving existing Store implementations and static clients
  unchanged. Managed IDs occupy an exclusive server-owned namespace; selected
  ordinary protocol/read paths use current native version/status rather than a
  cached registration. Secrets reveal once only after fresh known commitment.
  Selected discovery reflects managed Basic/web and owning-client introspection
  capability; registry projections cannot mutate retained static policy.

- Add separately composed access-only resource verification with immutable
  trusted tenant/client/version/issuer/environment/resource/scope policy and an
  opaque scope-bound result. Preserve the earliest original read, token and
  credential expiry without renewal, cache or caller-created principal; use the
  matching native profile rather than treating introspection metadata as access
  authority. Existing OAuth services and Store interfaces are unchanged.

- Add optional authenticated own-consent strict scope narrowing with exact
  consent/client versions, immutable resource, original sensitive-session
  freshness, same-browser CSRF and native request-key custody. Existing
  `ConsentManager` implementations remain source-compatible; use a matching
  explicitly selected native adapter for durable generation invalidation and
  metadata-only retry/recovery. Empty, unchanged and expanding sets deny.

- Carry optional native identifier custody and its original validity deadline
  for explicitly selected consented email UserInfo, without adding claim
  semantics to OAuth core or changing default openid-only composition.

- Preserve selected OIDC `prompt=login` and optional `max_age`, distinguishing
  absence from explicit zero. Return a bound fresh-authentication continuation
  rather than an unbound login loop; genuine completion retains the original
  client, redirect, state, nonce and S256 request. Other prompt variants deny.
- Fail closed when an older adapter drops selected authentication intent or
  ignores the child decision. Retain the earliest observed age deadline through
  Store waits/return; historical and unknown results disclose only metadata.
- Preserve the original command's historical correlation when a known native
  commitment returns after an authentication or original code/continuation
  deadline, without revealing a code, continuation or redirect or implying the
  consumed interaction is pending.

- Validate explicitly allowed HTTPS sector identifier URIs against actual
  registered redirect sets, enabling multi-host pairwise clients only with
  opaque issuer/environment/client/version-bound fetch provenance. Keep legacy
  public/single-host JSON and fingerprints unchanged; reconstruct URI evidence
  by fetching before admitting configuration, without runtime network renewal.

- Add optional immutable OIDC subject registration independently of client
  authentication type, with exact single-sector-host validation and trusted
  first-binding/native-claim projections. Nil policy preserves legacy client
  and grant framing; the four-method extension and concrete Service remain.

- Add the optional four-method OIDC seam without replacing the Service struct,
  bounded nonce custody, explicit reserved-scope composition and core-owned
  ES256/durable signing. ID tokens are reveal-once existing native grant output.
- Keep resource and extension scope catalogs separately owned at configuration
  admission; uncomposed services deny explicit or inherited identity refresh
  authority before native credential consumption.

- Add opt-in OAuth authorization-server discovery with immutable trusted
  endpoints and metadata derived from actual selected public, Basic and workload
  profiles. It publishes no OIDC, device, registration or signing capabilities;
  existing zero configuration remains unadvertised and unchanged.
- Add bounded own-consent get/list and fresh-session, origin/CSRF-protected
  withdrawal through the optional native `ConsentManager`. Withdrawal reports
  original durability metadata, never replacement credentials or unbounded
  per-grant results. Native use requires the matching forward consent profile.
- Snapshot workload policy at validation, construction and adapter boundaries
  so caller or adapter whole-value replacement cannot change tenant, identity
  or the access ceiling of an already constructed service.
- Add explicit configured platform/workload-owned Basic client-credentials
  access with immutable tenant/service-account/resource/scope/lifetime bindings,
  owning-client introspection and revocation. No human session, consent or
  refresh is created. Nil workload policy preserves existing web clients.
- Add explicitly enabled owning-confidential-client RFC7662 introspection for
  opaque access and refresh tokens, with separate Basic caller authentication,
  inactive-only unknown/foreign results and bounded native current-authority
  checks. Introspection remains disabled unless selected independently of client
  configuration; it is not resource-server authorization or cache evidence.
- Extend the configured platform-owned web profile with confidential
  `client_secret_basic` authentication for code exchange, refresh, revocation
  and their metadata recovery. Secrets are startup-only primitive-owned digests;
  secret/configuration changes require a new client version and retirement of
  old instances, not hot rotation or fleet-wide revocation. Public clients remain
  supported. Require exclusive bounded OAuth Basic credential channels.
- Add the experimental public-web-client/password-session OAuth profile:
  exact redirect/issuer policy, explicit bound consent, S256 codes, opaque
  access tokens, rotating refresh and client-bound native revocation.
- Add bounded grant-discriminated parsing, OAuth-owned reveal-once token
  custody and historical/unknown outcomes without credential redelivery.
- Reject unselected grants, confidential issuance, OIDC/device profiles and
  unauthenticated introspection instead of advertising partial support.

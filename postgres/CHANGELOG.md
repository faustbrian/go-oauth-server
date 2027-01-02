# Changelog

## Unreleased

- The device authorization flow admits a password session that completed
  TOTP, OTP or a security key: it can issue a device code, approve one, and
  its approved grant's polls issue tokens. Issuance, approval and the issuing
  poll fence that session's original factor in their Work, so a disabled,
  replaced or reset factor ends each; denial, cancellation, expiry and empty
  polls need no factor. A recovery-code source is refused before Work. The
  review page reads the browser through the MFA-capable session reader. Pins
  go-identity session/postgres and mfa/postgres 508f7f571.

- Delegated human-code token exchange admits an access token whose grant
  came from a password session that completed TOTP, OTP or a security key.
  The exchange fences that second factor in its transaction, as code exchange
  and refresh rotation do. Every issuing transition now refuses a grant from
  a recovery-code-completed session before its transaction, as
  browserSessionAdmission does; organization and passkey sessions are still
  refused. Pins go-identity mfa/postgres 780407df5, whose issuer factor fence
  admits the exchange.

- Managed client registration, reads, updates, deletion and secret rotation
  accept a password session that completed TOTP, OTP or a security key. The
  change Work fences that session's original factor through go-identity
  mfa/postgres; reads check it as introspection does, so a disabled, replaced
  or reset factor ends both. Pin mfa/postgres 2b50afc9 and the root that
  admits these sessions.

- RP-initiated end-session reads the browser through a reader that also
  authenticates completed password/MFA sessions, so a browser signed in with
  TOTP, OTP or a security key can end its own session. The ID-token hint's
  grant source must still equal that exact session, and the revoke still
  fences its factor. Other store reads keep the single-factor reader.

- Grants from a password session that completed TOTP, OTP or a security key:
  creating or approving the interaction, code exchange and refresh rotation
  require that factor's original enrollment and generation in Work, and
  introspection, UserInfo and resource reads require it too. A factor
  disable, replacement or reset therefore ends those grants. Denials, RP
  logout and revocation need no live factor. Delegated human-code exchange,
  the device authorization flow, consent changes, client management and
  organization sessions refuse such grants (fail closed) until they get
  their own fences. ID tokens carry the session's `amr`.

- Add `UserAnonymizeContributor`, the user anonymization consumers
  `oauth-server` and `oauth-server/oidc`, with `UserAnonymizeMigrationSource`
  for their checkpoint and index sources for device, pairwise and ID-token
  hint storage. `oauth-server` revokes the user's active grants and tokens,
  revokes their consents (or deletes them in a schema without the consent
  withdrawal history, where nothing references them), cancels the user's live device authorizations, and strips the
  authorization request, subject and account selection from token payloads
  and the issuance and grant provenance from device rows. `oauth-server/oidc`
  deletes the user's pairwise subject bindings, ID-token hints and userinfo
  locators. Each sweeps every composed user-bearing OAuth schema (`Schema` plus
  `RetainedSchemas`, such as a retained user API-key exchange history),
  erases whatever storage each has installed, answers unavailable when a
  schema lacks its grants or artifacts table or the checkpoint table is
  missing, and seals one combined acknowledgement, which `ReadUserAnonymizeCompletion` reads for
  the kernel completion source.

- Session-access JWTs no longer carry `owner_kind`, `owner_id`, `actor_kind`,
  `actor_id` or a membership `user_id`: no claim names the internal user, and
  the verifier takes the owner and actor from the durable grant. A token that
  still carries any of these claims is refused by the closed claim decoder,
  so tokens issued before this change stop verifying.

- Add `OrganizationDeletionConsumer`, the organization deletion consumers
  `oauth-server` and `oauth-server/oidc`. The `oauth-server` consumer revokes
  the grants the organization's authority issued: those of its API-key
  exchange and the session-access grants of a membership of it, in whichever
  of that storage is installed, also once its feature is no longer selected.
  `oauth-server/oidc` holds no organization-scoped state. `Apply` runs in the
  caller's transaction, revokes up to the configured limit of active grants
  and their active tokens per pass, and once none remain seals the
  acknowledgement at the organization's credential epoch: applied when the
  storage ever held such a grant, not-applicable otherwise. It refuses an
  organization that is not archived or deleted as forbidden, and missing
  storage a selected feature needs, at construction or in `Apply`, as
  unavailable. Issuance already fences on the organization row FOR SHARE, so
  no organization grant can be issued once the archive commits.
- Add `OrganizationDeletionAPIKeyIndexMigrationSource` and
  `OrganizationDeletionMembershipIndexMigrationSource`, one concurrent index
  each, through which the consumer reads API-key exchange grants by owning
  organization and session-access memberships by organization.
- Fix: JWT access tokens carried the raw internal user ID as `sub` for
  every non-pairwise grant (introduced with native JWT access issuance). The
  sub is now the composed OIDC extension's projection when one is composed,
  so it equals the ID token sub, or otherwise a keyed opaque subject under
  the new dedicated `Config.AccessSubjectKey`. A projection that returns the
  raw user ID is refused rather than issued. Every introspection response (access, JWT or opaque, and refresh)
  now reports that same sub instead of the raw user ID, with one convention
  per grant across issuance and introspection: a workload is its machine
  identity (in JWT access tokens too, which previously carried
  `client:<id>`), and a grant with no user is `client:<id>` (introspection
  previously reported none).
  Tokens issued by the earlier native JWT access code keep their raw `sub`
  until they expire, at most `AccessTTL` (5 minutes or less); no new token
  carries it.
  Breaking: `AccessSubjectSource` is required with JWT access or owning-client
  introspection. `AccessSubjectProjected` takes every sub from the composed
  OIDC extension and refuses a request without it; `AccessSubjectKeyed` uses
  `AccessSubjectKey` and refuses a projection. Like the key, never change it:
  adding or removing an OIDC child then cannot silently re-identify users.
  Breaking: `AccessSubjectKey` is required with `AccessSubjectKeyed`, with no
  fallback or derivation from another key. It must never rotate, because a new key
  re-identifies every user to every client.

- Issue RFC 9068 JWT access tokens when `Protocol.AccessFormat` is
  `AccessFormatJWT`, signed by the required `Config.AccessSigning` authority
  through the store's own signing lifecycle. The JWT's `jti` is the durable
  opaque access identity and its `exp` the durable expiry, so revocation,
  refresh-family replay and consent withdrawal are unchanged. Introspection,
  revocation, token exchange, UserInfo and every resource reader accept the JWT
  for this issuer, resource and client only. The `jti` digests in its own
  domain, so it is refused as an opaque bearer in either profile. `sub` is
  the pairwise subject for a pairwise client, never the raw user ID, and
  `ClientSubject` for grants with no user. A pairwise client's grant without
  a durable pairwise binding (no `openid` authorization) is refused JWT
  access by design (RFC 9068 section 6), never given the raw user ID. Pass the same authority the OIDC
  and session-access signers use: the store has one active-key selection. A
  different authority is not detected at construction, which does no I/O;
  it fails closed at the first issuance, because the key reservation
  admits only the store's selected key.
  Opaque access stays the `AccessFormatOpaque` profile, which refuses an
  `AccessSigning` authority.

- Require `github.com/faustbrian/go-identifier/v3` v3.0.0 instead of v2. The
  public API is unchanged.

- Add explicitly selected public pairwise bearer-only UserInfo through the
  original locator and subject owners, retaining secretless current authority
  and leaving existing public/default and confidential selectors unchanged.

- Select public single-host pairwise client metadata replacement through the
  existing native Work, preserving registered subject custody, no-secret class,
  original command recovery and prior-grant invalidation.

- Combine selected signed prelogin authorization with the existing public
  bearer UserInfo owner, retaining current opaque locator and issuer fences.

- Compose selected signed prelogin authorization with the original cookie,
  password session, consent and code Work. Consume the prelogin flow atomically
  while retaining ordinary authorization and metadata-only recovery.

- Compose registered pairwise choice with the existing selected positive-age
  owner, retaining current B, genuine expired B2 and original classified retry.

- Compose pairwise account choice with the existing selected immediate-freshness
  owner, retaining original actor, genuine B2 and late stable-sector binding.

- Support the selected default-subject positive-age account-selection profile
  while retaining the original freshness deadline and durable outcomes.

- Opt into default-subject account selection with immediate reauthentication:
  retain original actor A, actual enrolled B selection and independent new B
  session/CSRF fences in the original OAuth Work, with metadata-only recovery.

- Opt into pairwise account selection without eager original-user mappings;
  bind actual B once in original Work and recover approved or declined ambiguous
  completion as metadata only through existing native custody.

- Consume actual committed browser account selection within the original
  one-use OAuth continuation, preserving encrypted server-key custody, original
  protocol bindings and metadata-only uncertain-commit recovery.

- Admit the combined OIDC login/consent prompt set through the existing fresh
  authentication and explicit consent continuation without renewing custody.

- Report actual device-code duplicates only with native rollback/primary-absence
  proof, allowing one pre-reveal regeneration with a restrictive original-binding
  expectation. Changed prebound consent cannot silently select a new revision.

- Bind opt-in pending device issuance to exact existing native consent and the
  genuine session subject. Recheck its original epoch under the existing Work;
  withdrawal cannot fall back to unbound issuance or replacement consent.

- Opt into managed confidential `openid phone` bearer UserInfo through
  `NewPhoneBearerUserInfoStore`, retaining native verified-phone custody,
  subject-only narrowed grants and existing revocation fences.

- Check RFC 7591 initial-token startup readiness through the existing exact
  owner, audience, version and expiry reader without provisioning or consuming
  custody. An already-consumed, unexpired configured token remains provisioned
  without becoming eligible for another registration.

- Keep missing, inactive, wrong-version and registration-class denials distinct
  from unavailable or cancelled primary reads during managed-client update and
  deletion preparation. Retain original request-key replay ordering and existing
  read redaction without changing creation or secret rotation.

- Resolve authenticated public metadata through the primary managed-client
  registry without reading credential columns. Absent, deleted and currently
  policy-disabled registrations share the not-found outcome.

- Select managed public `openid profile` on native bearer UserInfo. A current
  consented display name is optional; narrower `openid` remains subject-only.

- Opt into bearer-only UserInfo for default-subject managed public,
  secretless clients with explicitly selected email. Reuse the existing
  locator and verified identifier authority; narrower openid grants disclose
  only the subject, and existing selectors stay unchanged.

- Keep opt-in pending device authorization bound to the original human
  subject. Recheck that authority before disclosure and require independent
  same-subject approval; ordinary public and Basic flows remain unchanged.

- Bind opt-in session access to the actual original organization membership
  through grant, issuance and resource verification. Keep every live decision
  inside its original bounded window, including warm-cache use.

- Deny fresh imported USER key exchanges after the owner is blocked.
  Previously warmed resource decisions retain their original bounded cutoff
  when invalidation has not arrived.

- Check startup readiness for a selected legacy USER exchange client without
  bootstrapping absent authority or adopting a withdrawn client epoch.

- Enable native operation-key exchange for the selected legacy USER source.
  Reuse original request custody without changing bare key bytes, modern
  profiles, or metadata-only replay semantics.

- Enable keyed native exchange for the selected modern organization source.
  Bind recovery to the original caller, organization and request, without
  changing the existing USER intent profile or revealing tokens again.

- Expose explicit process-local caching for the native workload verifier.
  Expired evidence requires a fresh native authority read.

- Opt into strict workload resource verification against the native token,
  directory, workload, calling client and original delegation lineage.

- Opt into bearer-only UserInfo for secretless managed public browser
  clients with the default subject and `openid` alone. Reuse the native
  locator and existing current-client, consent and signing authority.

- Opt into bearer-only UserInfo for default-subject managed confidential
  Basic clients with profile. Read the current display name from the existing
  primary identity profile owner and omit it on openid-only grants.

- Opt into bearer-only UserInfo for default-subject managed confidential
  Basic clients with email. Use the existing locator and verified identifier
  authority; an openid-only grant discloses only the subject.

- Verify private session access on configured public OAuth-only stores
  without selecting OIDC or other exchange profiles. Continue reading the
  same original authorization scope and version from primary storage.

- Select bearer-only UserInfo for trusted managed confidential pairwise
  clients through the existing locator and subject authority. The matching
  OIDC child and both native histories are required. The default-subject
  selector and existing token history are unchanged.

- Add explicit native bearer-only UserInfo constructors for managed confidential
  Basic, default-subject `openid` clients. Install the empty companion locator
  history before enabling; normal issuance/refresh records keyed locators in the
  original Work and all current client-bound authority fences remain required.
  Existing constructors, Config, tokens and recovery identities remain unchanged.

- Resolve the selected modern USER exchange operation key in the existing
  native PostgreSQL request history. Exact retries reconcile original root
  and descendant outcomes without recreating evidence or access credentials.

- Check the selected modern USER exchange client's current native epoch with
  a bounded read-only readiness call. Explicit Basic bootstrap remains required;
  the check neither initializes authority nor authenticates a caller or API key.
  Legacy, organization and workload profiles remain separate.

- Identify the selected native modern USER API-key exchange source for the
  opt-in HTTPS profile. The legacy and organization owners remain distinct.

- Compose separately selected default-subject managed confidential
  `openid email` through existing Basic, manager, consent, signing and native
  identifier/verification owners. Preserve exact safe metadata and original-key
  recovery without secret redisclosure. Independent RP validation, minimized
  ID tokens, consented email/verification and openid-only omission retain
  existing authority/withdrawal fences. No profile schema, phone selection,
  combined claims, SQL or HTTP/Reference profile is added.

- Compose separately selected default-subject managed confidential
  `openid profile` clients through the existing Basic, manager, consent,
  signing and native profile owners. Safe metadata and original keyed recovery
  retain exact scopes without redisclosing the creation secret. Consented
  current name remains UserInfo-only; absent/unconsented omission, minimized
  ID tokens, original expiry and withdrawal are unchanged. Adopt matching root
  support; no new SQL, schema or HTTP/Reference profile is introduced.

- Add opt-in staged portable consent capture through the original tracked
  subject Work and exact checkpoint. Require actual nullable-expiry history
  and a complete tracked writer cohort; preserve all retained active/revoked
  rows, real approval/expiry times and canonical scopes without credentials.
  Reject overflow beyond 255 complete rows and base-only/missing-cut data;
  order bounded complete results by consent ID and stage escaped bytes in chunks.

- Verify private session JWT resources against exact durable issuance and
  current consent, account, session family, client and signing authority.
  Optional cache reuse never extends the original verification window.

- Consume the private session proof and create its signed access grant in one
  native command. Keep only the keyed JWT commitment, never redisclose the
  bearer on retry, and leave the standard OAuth token endpoint unchanged.

- Prepare one short-lived private session access proof from a current browser
  session and committed consent. Replay and unknown completion return no proof.

- Add opt-in, digest-only storage for private session access JWT issuance.
  Leave existing OAuth artifact storage and signing history unchanged.

- Keep the base issuer free of identity password workflows by consuming the
  dedicated native organization credential authority. A standalone example
  exercises workload issuance, introspection and revocation without device,
  Reference, social login, enterprise federation or SCIM.

- Move experimental native device configuration, storage, and migration
  sources to `postgres/device`. Replace `store.DeviceStore(config)` with
  `devicepostgres.NewStore(store, config)`; use `devicepostgres.Config`,
  `MigrationSource` and `CompositionMigrationSource`. Existing SQL checksums
  and ordinary OAuth constructors remain unchanged.

- Add explicit verify-only legacy USER-key resource composition through the
  existing native token/current-source/lineage reader. Actual digest-only
  imports and narrowed descendants retain original identity and absent expiry;
  current revocation and bounded fail-closed cache behavior are preserved.
  Modern defaults, issuance, SQL and history remain unchanged.

- Compose modern USER-key opaque-resource verification through the existing
  native key/current-owner/client and persisted lineage readers. Repeat primary
  fences, preserve original observation deadlines and deny withdrawn or expired
  roots/parents/owners without session substitution or new schema.

- Adopt optional bounded warm decisions for modern organization access in the
  existing PostgreSQL resource verifier. Strict verification remains the
  default; expired decisions must recheck actual root and parent withdrawal.

- Allow explicit bounded process-local human resource decision reuse through
  the existing native verifier constructor, preserving strict zero-default
  reads and actual root/parent/current-owner authority on cold/expired reads.
  Warm decisions retain original evidence expiry without primary access;
  expired refresh outages deny. No SQL, migration or invalidation service is added.

- Support secret rotation for selected managed workload clients through the
  existing fresh human manager, sealed preparation and sole Work coordinator.
  Fence original directory/service-account epochs, retain reveal-once and
  metadata-only retry/recovery, invalidate old token incarnations, and preserve
  bounded exclusive predecessor overlap. Reuse installed client rotation and
  workload history without new schema, authority or journal ownership.

- Add separate fixed-organization modern API-key Store/Service/resource
  composition through existing native key/organization/Work owners. Preserve
  creator-independent integration authority, restricted real root/parent lineage,
  current withdrawal denial and original metadata-only recovery. Install the
  four forward tagged-owner schema steps before opt-in/bootstrap; old USER and
  optional workload histories/rows remain compatible without backfill, device
  dependency, public USER shape changes or a new journal/authority engine.

- Support explicitly selected imported bare SHA-256 USER-key exchange through
  the actual native verification/source-fence owners. Require exact agreement
  between root policy and verify-only source configuration; preserve absent
  historical expiry without unbounded OAuth access or renewed freshness.
  Narrowing, revocation/non-resurrection and original metadata-only recovery
  retain their existing owners. Modern issuance/defaults and SQL/history are unchanged.

- Add opt-in modern USER-key delegation through the actual native API-key
  verifier, fresh primary observations and registered Work source fences.
  Preserve key actor/USER subject/Basic caller separation, real key-root and
  OAuth-parent lineage, narrower access-only authority, root revocation and
  original metadata-only recovery. Install the seven forward API-key lineage
  steps before bootstrap/activation; old history/rows remain intact and no
  workload/device schema, fake session ancestry or new journal is required.

- Support explicitly selected metadata replacement for existing confidential
  single-host pairwise and public profile/email/phone OIDC clients through the
  existing Work/CAS/recovery owner. Preserve pairwise registration/binding and
  secret custody; old consent/grants/UserInfo deny and new grants use fresh
  consent/S256 with the same subject and selected claims. Reuse installed
  migration history without new SQL or a new authority engine.

- Support explicitly selected confidential Basic/default-subject/openid-only OIDC
  metadata replacement through the existing management Work/CAS and recovery.
  Preserve secret digest generations and default subject while invalidating old
  consent/grants/UserInfo. Reuse installed update/rotation/signing history with
  no SQL/schema change, extra secret reveal or RFC7592 management authority.

- Add explicit native public/default-subject/openid-only OIDC redirect and
  post-logout replacement through the existing management Work/CAS and original
  recovery. Reuse installed public/rotation/update histories without new SQL or
  schema. Secret custody, default subject and other OIDC-class exclusions remain
  unchanged; earlier client-version consent/grants/UserInfo access are withdrawn.

- Support native current-manager metadata replacement for no-secret public
  OAuth browser clients using existing public/update migration history and
  request-key recovery. The expected class is bound to immutable preparation
  and current registration; updates preserve null secret custody and invalidate
  earlier consent/grant versions. No new migration or RFC7592 authority is added.

- Support explicitly selected confidential Basic RFC7591 registration through
  the existing managed-client digest and reveal-once custody. Initial-token
  consumption and client creation remain one protected Work. The distinct
  confidential declaration requires matching kernel recovery support; roll out
  aware binaries and provision policy-bound custody before enabling. Public
  registration and unknown/replayed/recovered secret suppression are unchanged.
  Canceled direct-store delivery withholds client/secret output after commit
  while retaining the original completion for metadata-only recovery. No new
  migration, management endpoint or outcome journal is added.

- Add explicit `DeviceCompositionMigrationSource` for the selected populated
  consent/workload/signing/consent-expiry/workload-exchange history. Two bounded
  forward steps install and validate optional device state without changing
  published SQL, existing tokens or typed authority. Pause writers for the
  stored-column rewrite and complete validation before selecting device flow;
  other histories are rejected rather than adopted automatically.

- Canonicalize initial-token PostgreSQL timestamps to UTC before deriving
  registration command identity, and preserve classified storage outages and
  cancellation through registration/bootstrap readback. Invalid or consumed
  custody remains access-denied. First interrupted invocations no longer claim
  replay without observing original coordinator history. Adopt matching public
  root and kernel dependencies, including typed recovery of an interruption
  before retained preparation attaches to the original registration command.

- Add finite native RFC7591 public-client registration with an additive
  `ClientRegistrationMigrationSource`, digest-only initial-token provisioning,
  exact platform/tenant/issuer/environment/audience/version/scope binding and
  single-use consumption in the existing client-creation Work. Real managed
  clients use existing code/S256, refresh and terminal deletion. Original token
  custody recovers only the coordinator's historical command outcome, including
  lost COMMIT acknowledgement and proven rollback; no second outcome journal,
  manager-session substitute, public secret or RFC7592 capability is introduced.

- Reject invalid configured-workload coordinator leases, retained fingerprint
  keys and request-key configuration during native Store/Service construction,
  before startup can advertise unusable token issuance. Validation uses the
  existing kernel owner without database access or additional migrations.

- Add opt-in platform-managed workload clients using the existing fresh human
  manager, current authorization, CSRF, reveal-once Basic secret and terminal
  registry deletion. Exact trusted tenant/service-account/lifetime selections
  issue access only. Selected private inventory includes machine metadata;
  unselected human-only inventory and original web histories remain intact.
  Original matched-secret freshness fences protected issuance and delivery
  without requiring optional client-secret rotation history.

- Compose explicitly selected default-subject managed public account claims
  through the existing profile/identifier, consent, signing and grant owners.
  Select an exact root `PublicOIDCScopes` ceiling for `openid` plus desired
  `profile`, `email` and `phone` scopes; nil remains openid-only. Native current
  display name, authoritative email verification and verified phone claims stay
  consented UserInfo-only. Existing public-client/signing/profile/identifier
  histories and matching published root support are required; no new schema or
  claim-source callback is introduced.

- Reject incomplete OIDC scope narrowing before native consent/code or refresh
  consumption, including direct Store calls and inherited scope selections.
  Scope sets retaining identity claims require `openid`; valid subsets retain
  it, while intentional pure OAuth narrowing remains unchanged.

- Compose explicitly selected managed public single-host pairwise OIDC clients
  with the existing encrypted subject-key and stable-binding owners. Public-only
  trusted registrations can install, activate and reconstruct subject custody
  without a static or confidential client. Adopt matching root support, retain
  public-client/signing/pairwise histories and select `PublicClients`,
  `PublicOIDC` and exact `PublicPairwiseRegistrations`; no new schema is added.
  Existing public/default and confidential pairwise selection stays unchanged.

- Select immutable single-host pairwise subjects for managed confidential
  `openid` browser clients through an exact trusted registration allowlist.
  Creation, safe reads and original recovery retain that selection; existing
  encrypted subject-key custody and stable native bindings preserve equal-sub
  identity across reconstruction and key rotation without fabricating a static
  client. Adopt matching root/native support and append existing pairwise
  history before activation. Omitted selection retains original registration
  and request-intent bytes; managed public/multi-host/additional-claim and
  metadata-replacement profiles remain unselected.

- Support independently selected managed confidential Basic browser clients
  requesting `openid` alone with the default public subject. Genuine manager
  creation, safe reads, consent/S256, signed ID tokens, UserInfo, secret rotation,
  refresh and deletion reuse existing owners. Adopt matching root support and
  existing signing/rotation histories; no new schema or public-client activation
  is required. Metadata replacement and additional/pairwise claims stay unselected.

- Support explicitly selected managed public browser clients requesting `openid`
  alone with the existing default public subject. Current metadata, real
  consent/S256 grants, signed ID tokens, UserInfo, refresh, revocation and
  terminal deletion use the existing owners. Select matching root
  `ManagedClientPolicy.PublicOIDC` and compose the actual OIDC child; no new
  migration or change to the OAuth management scope ceiling is required.
  Confidential OIDC, pairwise/additional claims and managed public metadata
  replacement/secret rotation remain unselected.

- Add opt-in platform-managed public clients with `none` authentication and no
  generated or persisted secret. Genuine manager creation, current metadata,
  consent/S256 code, refresh, revocation, terminal deletion and original
  metadata-only recovery reuse existing native owners. Install the new
  `ClientPublicMigrationSource`, replace unaware serving instances, then select
  matching native/protocol `PublicClients` flags. Confidential-only deployments
  need no new schema; confidential custody and rotation remain unchanged.

- Opt into current consented OIDC display-name UserInfo using the existing
  primary profile repository and exact immutable schema configuration. Observe
  actual committed profile changes on the next authorized call without widening
  ID tokens or exposing image/custom fields; mixed snapshots, late withdrawal
  and original expiry deny all claims. Select matching root/child versions and
  compatible installed profile history; no new migration is required.

- Support explicitly selected refresh-issued human access exchange using bounded
  original S256 issuance provenance retained through native rotations. Existing
  grant/consent/current human authority, narrowed scopes, parent expiry and
  metadata-only retry/recovery remain mandatory. No new migration is required;
  replace old writers before activation and reauthorize refresh histories lacking
  original provenance rather than silently backfilling them.
  Disabling delegation preserves resumability of already prepared ordinary
  refresh rotations without granting exchange authority.

- Add explicit human code-issued opaque access exchange with separate bounded
  delegation ancestry, preserved consumed-code history, current human/consent
  and per-registration client epochs, and metadata-only retry/recovery. Append
  `HumanCodeExchangeMigrationSource` after the complete installed history,
  retire unaware writers and explicitly bootstrap actual source-bound client
  authority before activation. Preactivation higher-version registrations are
  supported without rewriting grants; disabling selection denies children while
  preserving ordinary roots. Public authority discovery supports withdrawal
  through the existing authorization owner without duplicating private key derivation.
  Keep human, session and workload authority namespaces distinct; required
  token audit, lifecycle and effect subjects identify the actual source access.

- Add selected workload-only RFC 8693 access exchange with durable bounded
  root/parent lineage, non-expanding authority, independent live client epochs,
  protected current-owner fences and metadata-only original-command recovery.
  Append `WorkloadExchangeMigrationSource` after workload history, initialize a
  distinct client authority namespace at each registration version and replace
  unaware writers before activation. Preactivation roots cannot silently acquire
  the new client epoch; issue new roots through the selected registration.
  Preserve populated silent-code roots by composing selected consent-expiry
  history before the final exchange suffix; later reverse ordering fails before
  mutation. Reusable sources support independent commands, exact intent-bound
  retries and metadata-only recovery of pre-COMMIT rollback after lease expiry.

- Add optional native unbound device authorization over existing client,
  session, consent, grant and token owners, with atomic required effects and
  original-command metadata recovery. Select the device factory and append its
  forward history only for the ordinary OAuth/consent profile; replace unaware
  writers before activation. Base construction requires no device schema or
  child import. Mixed workload/silent-OIDC histories remain unsupported by this
  first profile.

- Preserve original prepared token issuance across logout activation without
  regenerating signed output or adding logout authority to older tokens.

- Add opt-in `RPInitiatedLogout` through the existing coordinator and session
  owner's exact-source effect, with atomic protected OIDC audit/session lifecycle
  and original metadata-only recovery. Append `EndSessionMigrationSource` after
  signing history and the session owner's logout suffix; replace unaware serving
  instances before enabling. Explicit RP termination withdraws source grants;
  ordinary signout retains its prior grant policy. Only newly issued selected
  hints are associated; old hints are not backfilled. Mixed/off rollback after
  activation is unsupported. Adopt matching public kernel/session-owner pins.

- Bound optional logout state at the public native `Store.EndSession` boundary
  before hashing or preparation. Oversized or non-visible state denies without
  terminating the source session; empty and 1,024-byte visible state retain their
  exact original bytes.

- Admit exact OIDC `prompt=consent` through existing genuine-session and protected
  approval/denial transitions, even with reusable consent. Preserve original
  authority/deadlines, atomic required effects and metadata-only recovery with
  matching core/child versions; no additional schema or consent-reuse activation
  is required for this interactive profile.

- Supply existing native identifier/verification custody for approved OIDC phone
  scopes, preserving original grant/session/credential and exclusive freshness
  fences. Identifier-authority changes deny old grants rather than silently
  replacing their contact. No new OAuth migration or grant engine is introduced.

- Add opt-in bounded explicit-consent reuse for OIDC `prompt=none`, issuing fresh
  one-use codes without interaction or approval mutation. Append
  `ConsentExpiryMigrationSource`, replace old accepting writers, then select
  positive `ConsentReuseTTL` (1s..24h) on every accepting writer; mixed/zero-writer
  rollback after activation is unsupported. Legacy NULL is never reusable.
  Original expiry, current authority and <=20s observation fences survive waits,
  required-effect rollback and original metadata-only COMMIT recovery.

- Add selected managed metadata replacement with independent registration and
  secret generations, preserving both digest slots and original overlap expiry.
  Install forward `ClientUpdateMigrationSource`, replace all accepting old
  instances, then select `ClientMetadataUpdates` with rotation enabled. Existing
  encrypted preparation retains its original generation interpretation; sole
  Work, required risk/audit/outbox and original metadata-only recovery remain.
  Emit `oauth_client.configuration_changed.v1`; old grants require new approval.

- Add private managed-client metadata reads over genuine current session and
  exact platform policy, preserving original <=20s deadlines and late current
  owner/client fences. Scoped limit1..100 keyset pages select no secret material
  and create no commands, audit or lifecycle effects. No new migration is needed;
  existing rotation/deletion still independently require their mutation authority.

- Verify native adapters using patched Go 1.27.3 for GO-2026-6809 in
  `crypto/x509`. Consumers must also use a patched Go build toolchain.

- Add optional bounded confidential-secret rotation through existing manager,
  prepared-key, encrypted input, sole Work, audit/outbox and recovery owners.
  Install forward `ClientRotationMigrationSource` and replace old accepting
  instances before enabling `ClientSecretRotation`. Every rotation advances
  actual client authority, invalidating old grants/consent; overlap authenticates
  only new-version authorization and keeps at most one predecessor. Original
  matching-slot/deadline fences survive waits and final delivery; retries and
  recovery never reveal the successor. Emit `oauth_client.secret_rotated.v1`.

- Add selected platform-owned confidential-client creation/terminal deletion
  using existing authenticated human/session/CSRF, exact platform policy,
  prepared request keys, encrypted preparation, coordinator, audit and outbox.
  Append `ClientMigrationSource` after installed consent history and replace old
  accepting instances before activation. Current registry version/tombstones
  fence ordinary protocol, resource, consent and recovery paths without a
  positive registration cache or unbounded token revocation writes.
  Emit canonical OAuth-client creation/revocation lifecycle topics and return
  independently owned static registry projections, including nested policies.

- Compose direct opaque human-access verification over actual stored digest
  namespace, token/consent generation and current directory/user/identifier/
  credential/authorization owners. Fixed trusted policy rejects refresh and
  foreign custody; repeated late fences conserve original expiry and return no
  principal on cancellation or unavailable authority. The profile is uncached,
  read-only and requires installed/selected consent management; no new migration
  or change to existing grant/recovery configuration identities is introduced.

- Add separately selected strict own-consent narrowing through the existing
  kernel prepared request-key owner and sole coordinator. Preserve original
  fresh-session/CSRF authority and immutable tenant/subject/client/resource;
  advance the consent version/generation atomically to deny every older
  descendant. Required outbox failures roll back all effects; uncertain commits
  and same-key retries reconcile only original metadata across instances.
  Select `ConsentNarrowing` only after consent and kernel request-preparation
  histories are installed and the actual request-key/risk policies configured.
  Existing consent management and encrypted preparation identities are retained.

- Project selected email UserInfo custody through the existing identity
  primary repository with repeated identifier/token/consent/subject/key fences.
  Preserve the earliest original session, credential, OAuth and 20-second read
  deadline without storing email in OAuth grants or introducing a migration.

- Complete original OIDC login/maximum-age continuations with genuine newly
  authenticated same-user password sessions. Fence both original and new
  authority, preserve original deadlines/subject/request, and atomically adopt
  the source with consent and one-use code issuance. Existing encrypted
  preparation authenticates metadata-only recovery of ambiguous adoption;
  recovery and spent continuations never restart or redeliver the flow.
- Preserve terminal authentication-age denial and allow genuine fresh login
  to complete the same original continuation through the sole coordinator's
  checked preparation-start handoff. Install the shared kernel's forward
  `OAuthReauthenticationMigrationSource` before selecting this profile;
  other failures and ambiguous outcomes cannot start another attempt.

- Adopt core-validated HTTPS multi-host sector policy through existing client
  admission, fingerprints and durable bindings. Missing or changed registration
  provenance denies before execution. No new migration or document-expiry
  lifecycle is required; existing public/single-host grants remain unchanged.

- Add forward pairwise subject/key-custody history and atomic stable bindings
  in existing authenticated Authorize Work. Exact registered sector, policy and
  original grant association fence ID preparation and UserInfo. Stage/activate,
  encrypted readback, same-material rewrap and inactive retirement survive
  restart without changing existing subjects; install before opting in. Nil
  subject policy leaves original public/OAuth framing unchanged.

- Add selected OIDC preparation to the existing consent/code/S256 transaction
  and subject-bound current-authority UserInfo. Install forward signing history
  before selection: publication, active kid, greatest reserved expiry and
  compromise/retirement survive restart without private persistence. Unknown
  or replayed commands never redeliver signed material.
- Serialize signing selection, reservation, retirement and compromise against
  one native selection lock, rechecking key predicates after contention. Bound
  optional nonces before encoding and require the extension for inherited
  identity refresh authority without consuming rejected credentials.
- Conserve one whole-second access/ID-token expiry through native preparation,
  restoration, commit and return; recheck expiry after signing-key lock waits.
  Selected OIDC code access lifetime may be shortened by less than one second.

- Expose explicitly selected core OAuth discovery through the existing native
  service, without changing stored grants, migrations or recovery identity.
  A matching discovery-capable root pin is required; existing configuration
  remains unselected. A metadata-driven independent client exercises real
  password-session consent, S256 exchange, refresh and owning-client revocation.
- Add explicitly selected own-consent get/list/withdrawal using genuine current
  password sessions, current authority and a 15-minute sensitive-proof cap.
  Install `ConsentMigrationSource` in an exclusive window and retire old or
  unselected serving instances before enabling `ConsentManagement` everywhere.
  A versioned consent-generation barrier atomically denies all associated
  code/access/refresh descendants without fanout, emits `consent.revoked.v1`
  with the actual consent identity/version and supports original metadata-only
  recovery. Existing grant/parent lineage and published migrations are retained;
  explicit reconfirmation cannot resurrect an old generation.
- Add configured workload access through the existing coordinator, current
  directory/workload authorization owners, service-actor audit and lifecycle.
  Install `WorkloadMigrationSource` before enabling workloads, using an exclusive
  migration window and table/index/WAL headroom. Published base history and
  installed human code/refresh lineage remain intact; workload-only services
  require no password-session configuration. Unknown issuance recovers only
  original metadata, never access delivery or another issuance.
- Read actual issued opaque access/refresh state for explicitly selected,
  separately authenticated owning-confidential-client introspection. Recheck
  original primary subject/credential authority without caching or
  renewing freshness; inactive and foreign tokens disclose no metadata.
- Verify configured confidential-client Basic credentials before native token,
  revocation or historical token/revocation recovery effects or disclosure.
  Preserve installed unchanged public-client grants when adding confidential
  clients, and retain the existing current-primary-authority fences.
- Bind each explicit consent's independent identity/version to actual SQL and
  a same-transaction secondary lifecycle event. Use canonical transition names,
  distinguish actual scope changes from unchanged authorization, and preserve
  consent identity on explicit reconfirmation.
- Revoke a refresh family when concurrent use observes the winner's completed
  issuance, without credential redelivery or mutation during metadata recovery.
  Consumed refresh possession can withdraw its own surviving family.

- Add native password-session/public-client authorization, explicit consent,
  atomic S256 code exchange, rotating refresh and narrowly scoped revocation
  through the existing identity coordinator and current primary owners.
- Persist digest-only artifacts with exact root/parent/command lineage,
  explicit consent, immutable participant effects and forward-only migrations.
- Add metadata-only original-command recovery without credential regeneration
  or redelivery after ambiguous commits. Install native owner histories and
  retain original keys/configuration for outstanding grants and recovery.

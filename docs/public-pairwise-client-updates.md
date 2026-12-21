# Public pairwise client metadata replacement

This root profile extends `identity.oauth-server.client-update` for an existing
managed public, `openid`-only, single-host pairwise browser client. It is not a
native persistence, HTTP or reference-runtime enablement.

Select `ManagedClientPolicy.PublicPairwiseUpdates=true` together with
`PublicClients`, `PublicOIDC`, `PublicOIDCUpdates` and a nonempty exact trusted
`PublicPairwiseRegistrations` ceiling. Zero remains disabled and is omitted from
serialized policy, preserving existing policy identities. Construction rejects
the new selector without its existing update and registration prerequisites.

Call `Service.ClientUpdate` with existing genuine fresh manager session custody,
the same-browser CSRF token, issuer Origin, owner, tenant, request key, exact
client/version and `Management.Public=true`. Supply complete redirect and
post-logout redirect replacements within their independent trusted ceilings, and
`Scopes: []string{"openid"}`. Do not supply a subject registration in the
request: it is an immutable existing-client precondition, not editable metadata.

The current client must retain its exact trusted single-host subject
registration and public `none` authentication. New authorization redirects must
remain in its registered sector. Account claims, device grants, class changes,
foreign subject policies and confidential clients are not admitted by this
selector. The committed result must advance the expected version exactly once
and retain that same subject registration, class and requested metadata. A
changed or missing result subject policy is denied without returning metadata.

Core borrows the original manager proof and never renews its deadline across a
native call. This profile creates or reveals no secret. Existing confidential
pairwise and default-subject update selections remain independent.

A matching `ClientUpdater` must repeat current manager/owner authorization,
version and immutable subject-policy checks against protected state, preserve
the registration in durable preparation and history, and perform the existing
atomic client-authority advance and prior-grant/consent invalidation. The root
selector alone does not establish those durable effects or authorize a legacy
adapter to discard the subject registration. PostgreSQL/reference consumers
remain unselected until that separate native contract is implemented and tested.

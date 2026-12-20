# Optional native device authorization

Compose `NewStore` with the existing OAuth native store, dedicated retained
lookup keys and immutable device policy. The base OAuth adapter does not import
this optional package or require device migrations. See the
[device service walkthrough](../../device/README.md).

## Existing-consent prebinding

`device.Service.AuthorizeForConsent` selects `ExecuteDeviceForConsent` explicitly.
The native owner authenticates the original password session and client, then
derives its current consent by exact tenant, subject, client and requested scope
set. No caller-supplied consent selector is accepted. Missing, revoked, changed,
or differently scoped consent denies without unbound fallback or replacement.

This finite profile uses the ordinary non-expiring consent history and rejects
the separately selected silent-OIDC consent-expiry profile. It introduces no
migration or additional base bootstrap requirement. All serving readers/writers
must understand the optional issuance provenance before selecting it; older
strict readers reject those records instead of discarding their restriction.

Issuance remains pending and creates no grant or consent. Inspection and later
explicit same-subject approval revalidate the frozen consent identity, version
and generation. Approval uses the existing consent mutation owner to advance the
same active consent once, retaining its ID and generation. Pending polling,
approved polling and inspection retain those original bindings; another approval,
narrowing, withdrawal or regrant cannot renew them. Native consent locks precede
device/grant locks, keeping withdrawal and one-use polling in the same Work.

The real PostgreSQL consumer is
[`TestNativeDeviceConsentPrebindingReusesExactCurrentConsentAndDeniesWithdrawal`](../device_consent_prebinding_integration_test.go).

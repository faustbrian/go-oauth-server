# Changelog

## Unreleased

- A panic after the store committed an issuance, such as from the caller's
  clock, now returns the unknown outcome with the committed command ID, so
  `Recover` can reconcile it. It used to drop the command ID.

- Regenerate a colliding code pair once before reveal only on explicit native
  known-noncommit proof, retaining the original client, subject, scopes and exact
  consent revision. Unknown outcomes, denials and a second collision fail closed.

- Add explicit pending issuance bound to native-derived existing consent and
  the genuine session subject. Missing or withdrawn consent fails closed;
  same-subject explicit approval and one-use polling remain required.

- Accept empty device authorization forms with confidential Basic credentials
  when scope and resource are omitted. The OAuth authority still authenticates
  the client and selects its configured policy defaults; polling is unchanged.

- Add opt-in subject-bound pending device authorization using the original
  password session. The current client must still authenticate, and only
  later explicit approval by the same subject can create a grant.

- Adopt matching Identity and OAuth root dependencies while preserving the
  existing device authorization and v2 credential behavior.

- Document the native populated workload/OIDC/exchange coexistence profile and
  its separate immutable forward history. Existing ordinary-history consumers
  retain the original device migration and protocol APIs unchanged.

- Add separately composed native RFC 8628 device authorization for explicitly
  enabled public/Basic clients and recent authenticated password humans, with
  explicit comparison/CSRF, bounded polling and metadata-only unknown recovery.
  Adopt matching root/native versions and the optional forward migration;
  existing base OAuth bootstrap remains device-free. The selected profile is
  unbound and OAuth-only; pre-bound, HTTP/reference and OIDC profiles remain
  separate.

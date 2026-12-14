# Changelog

## Unreleased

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

# Pairwise selected immediate authentication

This opt-in extends registered-sector `prompt=select_account` with explicit
`max_age=0`. [Positive age](selected-oidc-pairwise-account-selection-max-age.md)
is selected separately. This profile reuses the
existing native account-set choice, immediate reauthentication and pairwise
mapping owners; no session, derivation, command or result authority is added.

Use `postgres.NewPairwiseFreshAccountSelectionStore` or
`postgres.NewPairwiseFreshAccountSelectionBearerUserInfoStore` with the original
same-primary account-set executor and exact existing subject policy. Existing
pairwise key, signing, OAuth and account-set histories/activation are unchanged.
The original pairwise constructor still rejects selected age; the ordinary
nonpairwise immediate constructor still rejects registered pairwise subjects.

The original pending grant retains A, the client, registered sector, redirect,
nonce, state, PKCE, scopes and one-use deadline. It creates no subject mapping
for A. Actual committed native choice proves the enrolled B1 cookie and its
independent synchronizer under original A custody. Completion additionally
requires a genuinely new B2 authentication for the same selected account after
the original grant was created, with its own current cookie and synchronizer.
An old B1, a real B session predating this request, fresh A, or B1's synchronizer
does not satisfy B2. Original Work rechecks current B2 admission and binding.

Only successful original Work adopts B and binds B's stable registered-sector
subject. An existing mapping is retained instead of today's derivation; no
already-bound grant is reassigned. Signed `auth_time` is B2's actual password
authentication time. Wrong proof or changed subject key creates no code or
mapping and does not adopt the pending grant. The genuine B2 retry retains the
original continuation/deadline. Replay never reveals another code.

Unknown completion suppresses material. Approved metadata recovery requires
the original A cookie and the exact adopted B2 cookie, not enrolled B1; it never
reselects or redelivers codes. Decline does not choose/bind any account and its
metadata recovery remains original-A-only.

For Reference, select
`ComposeStoresWithOAuthPairwiseFreshAccountSelection` and independently enable
the existing confidential HTTP graph. The existing
`AccountSelectionAuthorizationConfig.ImmediateFreshness` routes independent
actor-slot and reauthentication-CSRF custody to the native owner. It does not
grant membership or select subject policy by itself. After actual B2 sign-in,
retain original A's slot and synchronizer, enrolled B1's slot/synchronizer, and
the account-set container; the ambient B2 cookie and its new synchronizer are
only selected reauthentication evidence, never a replacement original actor.

The [native acceptance](../postgres/pairwise_account_selection_fresh_integration_test.go)
proves actual A/B custody, main denials, zero eager mappings, late B binding,
signed authentication time, unchanged protocol values, replay and uncertain
result custody. Reference's
`TestReferencePostgresPairwiseAccountSelectionFreshZeroHTTPS` journey uses real
distinct accounts and the independent RP discovery/JWKS/ID-token/
UserInfo proof, retaining an existing B mapping through actual B2.
This is selected product behavior, not full W2 or release qualification.

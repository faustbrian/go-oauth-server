# Pairwise selected authentication age

This opt-in composes the existing selected-age owner with registered pairwise
account choice. Use `postgres.NewPairwiseMaxAgeAccountSelectionStore` or
`NewPairwiseMaxAgeAccountSelectionBearerUserInfoStore` with the original
same-primary account-set executor, exact registered sector and activated native
subject policy. No alternative derivation, account, session or retry authority
is introduced. Original standalone constructors remain unchanged.

| Original requested age | Selected account authentication |
| --- | --- |
| Absent | Existing standalone account-choice semantics. |
| Zero | Genuine new same-account B2 after the original request is required. |
| Positive, B still within age | Enrolled B's original password authentication is used without another sign-in. |
| Positive, B expired | `login_required` retains the pending grant; genuine same-account B2 is required. |

The original A actor, exact client/sector, tenant, redirect, nonce/state, PKCE,
scopes and one-use continuation/deadline remain original. A's age is not B's
age. The native owner authenticates both enrolled members and any independent
B2 cookie/synchronizer. Current B's age deadline comes from its actual original
password proof, is never renewed by observation, and is checked again after
protected waits. Wrong, old or other-account proof cannot adopt the grant.

A genuine grant-row wait can cross that deadline after command start. The
existing Kernel terminal class retains definitive NotCommitted/login_required;
no pairwise mapping, grant adoption or code persists. Only genuine B2 may use
the existing classified handoff to retry that same original continuation, with
its original expiry and immutable protocol values. Unknown completion retains
the existing metadata-only recovery and no-material-replay contract.

Only successful original OAuth Work binds the selected B's stable sector
mapping. An existing mapping is retained instead of today's derivation; no
already-bound grant is reassigned. Signed `auth_time` comes from the actual B1
or B2 proof selected by the age rule. ID-token and UserInfo subjects agree.

For Reference, select
`ComposeStoresWithOAuthPairwiseMaxAgeAccountSelection` and independently enable
the existing confidential HTTP graph. Existing independent actor/target slots,
cookies and synchronizers stay authoritative; ambient B2 never replaces A.
The existing selected-age marker installs the existing Kernel terminal suffix
and verifies its actual CHECK allowance, including native-only nil HTTP.
Reuse existing pairwise/signing/account-set histories and replace unaware
writers before enabling the profile. No new migration SQL, schema or key is
introduced by this composition.

The [native acceptance](../postgres/pairwise_account_selection_max_age_integration_test.go)
proves current B, expired B2, a real post-start grant-row wait and retained
original retry/protocol custody. Actual Reference HTTPS additionally preserves
an existing B sector mapping and uses independent discovery/JWKS/ID-token/
UserInfo verification. This is selected product behavior, not full W2 or
release qualification.

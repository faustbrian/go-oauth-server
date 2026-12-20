# Pairwise account selection

This explicitly selected profile combines standalone `prompt=select_account`
with the existing registered-sector pairwise subject owner. It does not enable
selected `max_age`, prompt combinations, public Reference pairwise issuance,
UI, providers, new sessions or another account-selection authority.

The separately selected [immediate-authentication profile](selected-oidc-pairwise-account-selection-fresh.md)
adds only explicit `max_age=0`; this original constructor remains unchanged.
Selected positive authentication age has a separate
[bounded profile](selected-oidc-pairwise-account-selection-max-age.md);
the original standalone constructors retain their absent-age semantics.

Use `postgres.NewPairwiseAccountSelectionStore` with the actual same-primary
`session/postgres.AccountSetExecutor`, existing OIDC `SubjectPolicy`, exact
registered sector and versioned encrypted derivation key. Install and activate
that key through its existing native owner before traffic. The ordinary
default-subject selection constructor remains pairwise-disabled.

The original one-use continuation retains encrypted server-key custody, actor
A and its complete protocol request. It creates no subject mapping or grant
association for A. Actual native choice requires both enrolled member cookies
and independent synchronizers. Its opaque committed handoff permits original
OAuth Work to adopt B, check current subject-key readiness and use the existing
sector mapping. An existing B mapping wins over a fresh derivation; an already
associated grant is never reassigned. Client, redirect, tenant, nonce, state,
PKCE, scopes and deadlines remain original. Signed `auth_time` comes from B's
actual password proof; selection is not reauthentication.

Wrong member/CSRF or changed key selection creates no mapping or code and does
not adopt the pending grant. Explicit decline consumes the pending flow without
binding anyone. Source selection is a separate existing native command: later
OAuth denial can leave B active in the set without a distributed rollback or
replacement of the ordinary host cookie, which still belongs to original A.

Unknown commit suppresses material. Native `Recover` authenticates original and
selected current cookies for approved flows; declined flows instead require
only the original actor and encrypted original custody. Both return exact
metadata only, never reselect, reveal old codes or substitute commands. Retain
existing envelope/request/subject histories and deploy aware selected-profile
writers before enabling this profile. No migration is introduced.

Use `reference.ComposeStoresWithOAuthPairwiseAccountSelection` for the managed
confidential issuer and its existing pairwise key administration/history.
HTTP remains independent. `http/oauthserver.NewFeatureWithPairwiseAccountSelection`
adds choice to the existing confidential Basic authorize/continue routes and
retains exact slot-cookie and synchronizer custody. Defaults, public clients,
`none`, login and discovery/logout behavior are not expanded.

Selected native/Reference acceptance uses real distinct accounts, independent
RP signature/issuer/audience/nonce/state/PKCE verification and equal ID-token/
UserInfo subjects. It covers zero eager A mappings, existing B mapping,
denial without adoption, replay, key change and metadata-only uncertain
completion. This is not full OIDC/W2 or release qualification.

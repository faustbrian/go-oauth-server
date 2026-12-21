# Selected OAuth authorization before login

`NewAuthorizationPreloginService(core, signing)` composes the existing OAuth
service, its explicitly selected native pre-auth owner and its existing signing
service. It leaves ordinary `Service.Authorize`, its `LoginRequired` response,
discovery and HTTP exposure unchanged. The native store must implement the
complete `AuthorizationPreloginStore` contract and report its explicit immutable
selection through the no-I/O `AuthorizationPreloginConfigured` predicate. A
legacy native owner is rejected at construction. The signer's configured
lifetime must cover the original five-minute flow.

`Begin` validates the current managed browser registration and complete
code/S256 request. The session owner issues one original schema-4 transaction
and its distinct host-only OAuth cookie. Only a new known native commitment
followed by successful signing returns both that cookie and the reveal-once
context. A later signing/delivery failure preserves the original commitment
metadata without returning credentials. Retries must not invent rollback or
renew the original flow.

The context uses the existing key lifecycle, reserved signing expiry and
current verification-key lookup, with purpose `golib-oauth-authorize+jwt`.
It binds issuer/audience, environment, tenant, flow ID, client version and the
complete typed request. NumericDate expiry rounds down within the original
native lifetime. It is not an ID/access token, session or replay authority.
Do not log, automatically serialize or place its credentials in diagnostics.

`ClientGetPublicPrelogin` requires the original signed context and actual flow
cookie, then rechecks the issued primary flow and exact current registration.
It returns only the client ID, without class, owner, version, redirect, resource
or scopes. Its result supplies no permission to complete authorization.

After real password login, `Authorize` accepts the same context/cookie and the
current issuer-origin session/CSRF custody. It cannot replace any original
authorization field. The core retains its existing session and OIDC admission;
the native owner must consume the original session-owned flow with the existing
OAuth interaction in the same protected transaction. Replay, wrong custody,
expired context or withdrawn client authority must deny without a new grant.

The existing session coordinator remains the flow issuance/replay owner, and
the existing OAuth coordinator remains the interaction/code/consent owner.
No alternate signer, replay cache, journal, session issuer or login mechanism
is introduced. Silent and account-set interactions are not selected by this
profile. HTTP and Reference composition remain separate explicit consumers.

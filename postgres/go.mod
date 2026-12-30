module github.com/faustbrian/go-oauth-server/postgres

go 1.27.0

require (
	github.com/coreos/go-oidc/v3 v3.21.0
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261224091426-aac05399b81f
	github.com/faustbrian/go-authentication/v2 v2.1.0
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261222034754-8f51b5da9135
	github.com/faustbrian/go-capability/v2 v2.1.1-0.20261220064427-add80efc27d3
	github.com/faustbrian/go-clock v1.2.1
	github.com/faustbrian/go-http-client/v2 v2.1.0
	github.com/faustbrian/go-identifier/v2 v2.1.0
	github.com/faustbrian/go-identity v0.0.0-20261228022248-58002a3efcff
	github.com/faustbrian/go-identity/apikey v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/apikey/postgres v0.0.0-20261212184244-4e40ac14fab2
	github.com/faustbrian/go-identity/delivery v0.0.0-20261223020525-9dd5ec3f3fc6
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261214020623-6dd2a7cfe758
	github.com/faustbrian/go-identity/email v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/http v0.0.0-20261202111903-16ab736f2248
	github.com/faustbrian/go-identity/http/email v0.0.0-20261130095311-3747b08ccf1d
	github.com/faustbrian/go-identity/http/oauthserver v0.0.0-20261202113103-265e579238f3
	github.com/faustbrian/go-identity/http/password v0.0.0-20261130094826-076fe7d3e2d1
	github.com/faustbrian/go-identity/http/session v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/identitytest v0.0.0-20261223202210-2514c67c4b9b
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261230093955-780407df50fa
	github.com/faustbrian/go-identity/otp v0.0.0-20261225151540-727180db2055
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261227140727-45296046f112
	github.com/faustbrian/go-identity/password v0.0.0-20261130092459-aa8fd86bee9a
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261130100526-40c4f1038ccf
	github.com/faustbrian/go-identity/phone v0.0.0-20261215105204-5b64343a298d
	github.com/faustbrian/go-identity/postgres v0.0.0-20261228124157-3f5bb5f694f8
	github.com/faustbrian/go-identity/reference v0.0.0-20261202060518-ef70d62eb98f
	github.com/faustbrian/go-identity/risk v0.0.0-20261228123710-d484d1ddfdef
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261220125905-9086081bdc48
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/session v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-migrations/v3 v3.2.2
	github.com/faustbrian/go-oauth-server v0.0.0-20261230094517-8217ed08112f
	github.com/faustbrian/go-oauth-server/device v0.0.0-20261223020926-d7f98abdf59f
	github.com/faustbrian/go-oauth-server/oidc v0.0.0-20261224065621-02294254d61c
	github.com/faustbrian/go-organization v0.0.0-20261202083413-04c3c75c2bf0
	github.com/faustbrian/go-organization/postgres v0.0.0-20261213024008-63f79ab7be5e
	github.com/faustbrian/go-password/v2 v2.1.0
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.1.0
	github.com/faustbrian/go-secret-envelope/v2 v2.0.3
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261224015742-4e726763b80c
	github.com/jackc/pgx/v5 v5.13.0
	golang.org/x/oauth2 v0.38.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/dlclark/regexp2/v2 v2.14.0 // indirect
	github.com/faustbrian/go-authentication v1.2.2 // indirect
	github.com/faustbrian/go-authentication/oidc v1.1.0 // indirect
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261113095502-c3c7b7cba8f4 // indirect
	github.com/faustbrian/go-authorization/v5 v5.2.0 // indirect
	github.com/faustbrian/go-circuit-breaker v1.1.0 // indirect
	github.com/faustbrian/go-http-middleware/v2 v2.1.0 // indirect
	github.com/faustbrian/go-identifier/v3 v3.0.0 // indirect
	github.com/faustbrian/go-identity/anonymous v0.0.0-20261130095311-3747b08ccf1d // indirect
	github.com/faustbrian/go-identity/anonymous/postgres v0.0.0-20261130101209-88494ad0eccb // indirect
	github.com/faustbrian/go-identity/http/anonymous v0.0.0-20261130100723-5d83ad7e79cf // indirect
	github.com/faustbrian/go-identity/http/apikey v0.0.0-20261130103105-ef7be5273c3c // indirect
	github.com/faustbrian/go-identity/http/impersonation v0.0.0-20261129232516-f70d32512680 // indirect
	github.com/faustbrian/go-identity/http/magiclink v0.0.0-20261130101209-88494ad0eccb // indirect
	github.com/faustbrian/go-identity/http/mfa v0.0.0-20261130100206-37ef49012e02 // indirect
	github.com/faustbrian/go-identity/http/oauth v0.0.0-20261130100206-37ef49012e02 // indirect
	github.com/faustbrian/go-identity/http/organization v0.0.0-20261130102240-a000b5dfc6cd // indirect
	github.com/faustbrian/go-identity/http/otp v0.0.0-20261130095311-3747b08ccf1d // indirect
	github.com/faustbrian/go-identity/http/passkey v0.0.0-20261130100206-37ef49012e02 // indirect
	github.com/faustbrian/go-identity/http/phone v0.0.0-20261130103105-ef7be5273c3c // indirect
	github.com/faustbrian/go-identity/http/scim v0.0.0-20261130062950-635c1766619c // indirect
	github.com/faustbrian/go-identity/http/sso v0.0.0-20261130103105-ef7be5273c3c // indirect
	github.com/faustbrian/go-identity/i18n v0.0.0-20261205082907-133b39edc2dd // indirect
	github.com/faustbrian/go-identity/impersonation v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/impersonation/postgres v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/magiclink v0.0.0-20261130095311-3747b08ccf1d // indirect
	github.com/faustbrian/go-identity/magiclink/postgres v0.0.0-20261130103105-ef7be5273c3c // indirect
	github.com/faustbrian/go-identity/mfa v0.0.0-20261229184628-ebaa01927b82 // indirect
	github.com/faustbrian/go-identity/oauth v0.0.0-20261130021044-8a62cfb5d973 // indirect
	github.com/faustbrian/go-identity/oauth/onetap v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/oauth/postgres v0.0.0-20261130103105-ef7be5273c3c // indirect
	github.com/faustbrian/go-identity/oauth/providers v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/oauth/proxy v0.0.0-20261129232516-f70d32512680 // indirect
	github.com/faustbrian/go-identity/risk/valkey v0.0.0-20261225211011-5cc359d90257 // indirect
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/username v0.0.0-20261220062139-e8b912bba3be // indirect
	github.com/faustbrian/go-json-schema/v2 v2.0.2 // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/faustbrian/go-migrations/v5 v5.0.0 // indirect
	github.com/faustbrian/go-openapi/v2 v2.1.0 // indirect
	github.com/faustbrian/go-passkey v0.0.0-20261126062737-ca9ab84a0932 // indirect
	github.com/faustbrian/go-passkey/postgres v0.0.0-20261130101924-5de282703827 // indirect
	github.com/faustbrian/go-scim v0.0.0-20261130061111-5761e01ed273 // indirect
	github.com/faustbrian/go-scim/organization v0.0.0-20261130021429-970ad07e586b // indirect
	github.com/faustbrian/go-scim/postgres v0.0.0-20261130082849-fc61a5abfced // indirect
	github.com/faustbrian/go-sso v0.0.0-20261130012707-b851ca25b0c2 // indirect
	github.com/faustbrian/go-sso/oauth2 v0.0.0-20261130012707-b851ca25b0c2 // indirect
	github.com/faustbrian/go-sso/oidc v0.0.0-20261130012707-b851ca25b0c2 // indirect
	github.com/faustbrian/go-sso/postgres v0.0.0-20261130112522-4ddcc8db21ba // indirect
	github.com/faustbrian/go-sso/saml v0.0.0-20261130012707-b851ca25b0c2 // indirect
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2 // indirect
	github.com/faustbrian/go-webauthn v0.0.0-20261229185226-e642ab4e996a // indirect
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261229185226-e642ab4e996a // indirect
	github.com/felixge/httpsnoop v1.1.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/gofrs/uuid/v5 v5.5.1 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/knroy/go-xml/v2 v2.3.1 // indirect
	github.com/mfridman/interpolate v0.2.0 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.1.0 // indirect
	github.com/pressly/goose/v3 v3.30.2 // indirect
	github.com/valkey-io/valkey-go v1.0.80 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

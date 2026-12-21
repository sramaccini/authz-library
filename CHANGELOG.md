# Changelog

Format [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- Release workflow: the Maven Central step waits for validation only, no longer for publication, which can exceed the
  plugin's 30-minute limit and made the 2.9.0 run fail although the artifacts were published.

## [2.9.0] - 2026-12-17

First release also published on **Maven Central** (OpenDevTrack's request A11, issue #29), with the same coordinates
as GitHub Packages. No API change, no migration.

### Changed

- Documentation translated into English (README, CHANGELOG, HANDOFF, `docs/`, pom descriptions, admin API summaries
  in the OpenAPI definition).
- Code translated into English: comments and javadoc, test names and assertion messages, configuration and workflow
  comments. Log messages and the messages of `UserNotAuthorizedException`, `TenantSelectionRequiredException` and
  the startup `IllegalStateException`/`IllegalArgumentException` are now in English too: update any log filter or
  alert that matched the old Italian text. HTTP responses (status, Problem `type`, `title`) are unchanged.
- Released Flyway migrations (`V1`–`V5`) and the demo seeds keep their Italian comments: changing them would change
  their checksums and break validation on existing databases.
- `.gitignore` excludes local AI assistant files.

## [2.8.0] - 2026-11-29

Completes the operational roles of 2.7.0 (Quadrava's ADR-28, `contracts/authz.yaml` 0.2.0). No migration.

### Added

- `GET /authz/roles?app=`: the user's roles on the session's tenant, `[{id, label, base}]`, base roles first and then
  operational ones; `404` without operational roles, `400` without `app` (Problem).
- `SessionContext.baseRoles`, `Resolved.baseRoles` and `AuthorizationContext.baseRoles`: the base roles with their
  labels, filled by the RBAC next to the operational ones. The 2.7.0 constructors remain; sessions already open are
  read without them, and `/authz/roles` then uses the codes in `roles` as labels.
- RBAC admin API: `base` in `RoleView`, `RoleCreateRequest` (absent: base role) and `RoleUpdateRequest` (absent:
  unchanged), written to `app_role.is_base` and to the audit log with the rest of the role.
  `docs/authz-admin-openapi-spec.json` regenerated. Before, it could only be set by migrations.
- Publication on **Maven Central** (OpenDevTrack's request A11, issue #29), with the same coordinates and GitHub
  Packages unchanged: `central` profile (javadoc, GPG signatures, `central-publishing-maven-plugin`; the example is
  not published) and a release-workflow step, active when the Central Portal secrets exist. `<developers>` in the
  pom, as Central requires.

## [2.7.0] - 2026-11-25

Request from Quadrava CE: operational roles, one at a time (ADR-28, `contracts/bff.yaml` 0.6.0). Migration `V5`.

### Added

- Migration `V5__operational_roles`: `app_role.is_base` (default `TRUE`: every existing role stays a base role and
  permissions don't change) and `app_user.last_role_code`, the last operational role used.
- Operational roles: with `is_base = FALSE` roles on the tenant, the session has one of them active (the preferred
  one, then the last used, then the first by code) and the permissions of the base roles plus that one.
  `AuthorizationService.resolve(username, tenant, preferredRole)`; requests with a token get the permissions of all
  roles.
- `SessionContext`: `operationalRoles` (`SessionContext.Role`, `{id, label}`), `currentRole` and `offersRole`; the
  previous constructor remains. Same `serialVersionUID`: sessions already open are read without roles.
- `AuthorizationResolver.resolve(username, tenant, preferredRole)`, with a default implementation that ignores the
  role; `Resolved` has `operationalRoles` and `currentRole`, and the previous constructors remain.
- `POST /bff/role` `{"role": "<id>"}` (CSRF): `204` with the new `X-Permissions-Version`, `404` for a role not
  offered, `400` for a different body. `/bff/user` has `operationalRoles` and `currentRole` when the user has any.
- `X-Active-Role` header: for the application it is the session's active role, never the page's.
- Tests: `BffRolesTest`, `AuthorizationServiceTest`, `RbacPostgresTest`.

### Changed

- The permissions version (`X-Permissions-Version`) includes the active role, so it changes on every role switch;
  without an operational role it is the same as before.
- A tenant switch keeps the operational role if the user also has it on the new tenant.

## [2.6.0] - 2026-11-19

OpenDevTrack's request A10 (GDPR, ASVS 8.3.2; issue sramaccini/open-devtrack#24). No migration.

### Added

- `RbacAdminService.forgetUser(actor, tenant, username, pseudonym)` and
  `POST /api/v1/admin/tenants/{tenant}/users/{username}/forget`. In the tenant's audit entries the name becomes the
  pseudonym, in actor, target and JSON values. If the user has no role left on any tenant, it deletes the `app_user`
  row with the personal tokens and also pseudonymizes the entries without a tenant. It writes a `USER_FORGOTTEN`
  entry with only the pseudonym. The rules are those of `replaceUserRoles`, and the user must have no roles on the
  tenant. It joins the caller's transaction.
- `RbacAdminService.findUser(actor, username)`: an `Optional` that throws no exception for an unknown user.
- Tests in `RbacPostgresTest`.

### Changed

- Login: if the `AuthorizationResolver` returns no email (a resolver that knows only the username), the session uses
  the IAM's `email` claim; a tenant switch keeps the session's one. Reported by Quadrava.
- README, token relay: don't copy the `X-Permissions-Version` of a forwarded service's response.

## [2.5.0] - 2026-11-18

### Added

- **Mozilla Public License 2.0** (`LICENSE`, `<licenses>` in `pom.xml`): the libraries can be used, also in
  Quadrava CE.
- **Token relay** (Quadrava CE's request for its reference BFF): with `authz.bff.token-relay.enabled: true` the login
  keeps the OIDC registration's authorized client, with access and refresh token, in the session (Redis) instead of
  removing it. The `SessionAccessTokens` bean gives the access token of the session's user
  (`forRequest(request, response)`), refreshed with the refresh token if it expires within `clock-skew` (60s), to
  forward it to separate services. Empty without a session or if the refresh fails: refresh token expired or revoked
  → client removed (a new login is needed), IAM unreachable → client kept. The tokens end with the session (logout,
  revocation, back-channel logout). Off: behaviour unchanged.
- Tests: `BffTokenRelayTest` (Redis, fake token endpoint).

## [2.4.0] - 2026-11-18

OpenDevTrack's requests A8 and A9 (ASVS 3.7.1, 4.3.3, 11.1.4). All optional; no change to the `bff.yaml` and
`authz.yaml` contracts, no migration.

### Added

- **Recent login** (A8): `authz.bff.recent-login.paths` (with an optional method, `POST /api/me/tokens`) and
  `max-age` (15m). A session authenticated on the IAM more than `max-age` ago gets `401` on those paths with the
  Problem `urn:problem:authz:recent-login-required` (and `maxAge` in seconds). At login the session records the ID
  token's `auth_time`.
- `/bff/login?max_age=<seconds>`: passes `max_age` to the IAM in the authorization request, also with a session
  already open. Checked on Keycloak 26: with `max_age=0` it asks for the password again inside the SSO session and
  updates `auth_time`. `400` for a non-numeric value.
- **Session rate limit** (A9): `authz.bff.session-rate-limit` (`enabled`, `paths` `/api/**`, `max-requests` 600,
  `window` 1m, `redis-key-prefix` `authz:ratelimit:session:`): a per-user limit on requests from browser sessions,
  `429` with `Retry-After`.
- Tests: `BffGuardsTest` (Redis).

### Fixed

- The Problems written by the BFF's filters (`401`, `403`, `429`...) had `charset=ISO-8859-1`; now UTF-8.

## [2.3.0] - 2026-11-18

OpenDevTrack's request A7 (ASVS 3.3.3, 3.3.4). No change to the `bff.yaml` and `authz.yaml` contracts.

### Added

- **The user's sessions**: `GET /bff/sessions` (opaque id, creation, last access, login IP and user agent, tenant,
  current session), `DELETE /bff/sessions/{id}`, `DELETE /bff/sessions` (all but the current one). At login the
  session records IP, user agent, and the IAM's `sid` and `sub`.
- **OIDC back-channel logout**: with `authz.bff.backchannel-logout.enabled: true`, `POST /bff/backchannel-logout`
  ends the BFF sessions linked to the `sid` (or the `sub`) of the IAM's logout token. Redis keys `authz:oidc:`
  (`redis-key-prefix`) from `sid`/`sub` to the user. Development realm configured (back-channel URL, *session
  required*) and `extra_hosts` for Keycloak in `docker-compose.yml`; the demo app enables it.
- `GET /bff/admin/users/{username}/sessions`: a user's sessions for administration, with the revocation rules.
- `/bff/backchannel-logout` in `BffControllers.PUBLIC_PATHS`.
- Tests: `BffSessionsTest` (Redis, login with the real `LoginSuccessHandler`, signed logout tokens). Logout token
  format checked on Keycloak 26.

## [2.2.0] - 2026-11-12

OpenDevTrack's requests (A1, A2, A4, A5, A6; A3 was already in 2.1.0). All optional: without new properties the
behaviour is that of 2.1.0, apart from the `V4` migration applied by `authz-rbac`. No change to the `bff.yaml` and
`authz.yaml` contracts.

### Added

- **Application permissions** (A1): `PermissionContributor` beans (`authz-session`) add permissions to the session
  (`permissions(session)`, for example project roles) and decide checks on a resource
  (`check(session, permission, resource)`; the first one that answers decides). `/authz/capabilities`, `/authz/check`
  and `X-Permissions-Version` use the same effective set, so the version changes when the permissions added by the
  application change. Without contributors the version stays that of 2.1.0.
- **Dedicated schema** (A2): `authz.rbac.schema: authz` puts tables and migration history in the given schema
  (created by Flyway if missing) and qualifies all the library's queries; the application's schema stays its own.
- **Token access** (A4): with `authz.bff.bearer.enabled: true`, requests on `authz.bff.bearer.paths` (default
  `/api/**`) can use an IAM `Authorization: Bearer <access token>` instead of the cookie: signature, expiry and issuer
  verified (the OIDC registration's issuer or `authz.bff.bearer.issuer-uri`), clients allowed in `allowed-clients`
  (`azp` claim, empty = all), tenant from the `X-Tenant` header (default: the last used, which the token does not
  change), no session created, no CSRF. Cookie and token together → `400`; invalid or expired token → `401` with
  `WWW-Authenticate: Bearer error="invalid_token"`; user or tenant not authorized → `403`; per-user limit on Redis
  (`rate-limit.max-requests` in `rate-limit.window`, default 600 per minute) → `429` with `Retry-After`. The
  `Authentication` is a `TokenAuthentication` (a subclass of `SessionAuthentication`, with `client()`):
  `@AuthenticationPrincipal SessionContext` and `@PreAuthorize` work as with the session.
- **Tenant directory** (A5): `TenantDirectory` (active users with at least one role on the tenant, `search` and
  `find`) and, with `authz.rbac.directory.permission: <permission>`, `GET /api/v1/directory/users?q=&limit=` on the
  session's tenant.
- **Personal access tokens** (A6): with `authz.rbac.tokens.enabled: true`, `GET/POST /api/v1/tokens` and
  `DELETE /api/v1/tokens/{id}` (only from a browser session). The `pat_…` token is shown only at creation; the
  database holds its SHA-256. Maximum lifetime `max-days` (366, default 90), at most `max-per-user` (20) active
  tokens, creation and revocation in the audit log, tokens invalidated if the user is deactivated. With token access
  enabled the BFF accepts them as bearer tokens (`client()` = `personal-access-token`).
- Migration `V4__personal_access_tokens.sql` (`personal_access_token` table).
- `AuthorizationResolver.resolveForToken(username, tenant)`, by default the same as `resolve`; the `authz-rbac` one
  does not update the last tenant used.
- Tests: `BffBearerTest`, `BffBearerRateLimitTest` (Redis), `RbacSchemaTest` (PostgreSQL), contributors in
  `BffContractTest`, directory and tokens in `RbacPostgresTest`.

## [2.1.0] - 2026-11-01

No change to the `bff.yaml` and `authz.yaml` contracts: upgrading from 2.0.x only takes a version change.

### Changed

- Error messages (`detail` of the `application/problem+json` Problems) in English, in the BFF, in `/authz/*`, in the
  session filter and in the admin API. The `title` was already the HTTP status's standard phrase; `type` and error
  codes don't change.
- Keycloak development realm: the `bff-gateway` client also accepts `http://localhost:8090` (return from login,
  origin and page after logout), for Quadrava's runtime image.

### Added

- Integration tests with Testcontainers: `RbacPostgresTest` (PostgreSQL 17: migrations with their own history,
  permission-format constraint, login tenant and last tenant used, delegate rules, audit, optimistic locking of roles)
  and `BffRedisTest` (Redis 7.4: indexed session, revocation of all of a user's sessions, a session from another
  version). They need Docker; without it they are skipped.
- `docs/authz-admin-openapi-spec.json` generated by springdoc (only in tests) and checked by the build:
  `AdminOpenApiTest` fails if the definition does not match the controller.

### Fixed

- `docs/authz-admin-openapi-spec.json` was stuck at 1.x in places: permission format `a:b` instead of
  `domain.resource.action`, global permissions `*-global`, missing `minimum: 0` constraint on `version`.
- A Redis session written by another version (renamed classes, as `it.logicware.authz` → `com.logicwarez.authz`, or
  another `serialVersionUID` of `SessionContext`) made every request of the user answer `500`. Now `authz-session`
  registers `springSessionDefaultRedisSerializer` (`TolerantSessionSerializer`): the unreadable attribute is ignored
  and the session counts as absent (`401`, or a new login on `/bff/login`). Disable it by defining your own bean with
  that name. Reported by Quadrava.

## [2.0.1] - 2026-10-31

### Fixed

- With a valid session, a non-existent path answered `401` instead of `404`, and an asynchronous response (event
  stream, `Callable`) on an authenticated path ended in `401`: `SessionContextFilter` did not run in error dispatches
  (to `/error`) and async dispatches. Reported by Quadrava: its runtime reads every `401` as an expired session and
  logs in again in a loop.

## [2.0.0] - 2026-10-31

Maven coordinates `com.logicwarez.authz:authz-session|authz-rbac|authz-bff:2.0.0`, Java packages
`com.logicwarez.authz.*`. The provisional publications of the same day (`com.enterprise.authz` 2.0.0 and
`it.logicware.authz` 3.0.0, the same code under another namespace) are withdrawn: don't use them.

First release of the libraries: ms-authz is no longer a set of services (BFF gateway, auth-service, starter with
`X-Session-ID`) but three Spring Boot 4.1 / Java 25 libraries to embed in an application. The 1.x service code has
been removed.

### Added

- `authz-session`: `SessionContext` in a standard Spring Session Data Redis session, `SessionContextConfigurer` for
  Spring Security, `AuthorizationResolver` interface.
- `authz-rbac`: RBAC model on PostgreSQL with its own Flyway history (`authz_schema_history`), in-process resolution
  at login, `/api/v1/admin/**` admin API with audit.
- `authz-bff`: OIDC login, logout on the IAM, session revocation, login rate limiting, compliant with Quadrava's
  `bff.yaml` 0.3.0 and `authz.yaml` 0.1.0 contracts (`npm run conformance:bff` kit: 13 out of 13):
  - `GET /bff/login?return=<page>`: returns to the page after login; accepted only if its origin is an application
    (`authz.bff.frontend.allowed-origins` or the BFF's public origin), otherwise `400` Problem; with a session already
    open it returns right away;
  - `GET /bff/user`: `username`, `name`, `email`, `roles`, `tenants` (`id`, `label`), `currentTenant`;
  - `POST /bff/tenant` `{"tenant": "<id>"}`: switches the session's tenant (`204`, `404` if not offered);
  - `POST /logout`: `200 {"redirect": "<logout on the IAM>"}`;
  - `GET /authz/capabilities?app=` and `POST /authz/check` on the session's permissions;
  - `X-Permissions-Version` header on every authenticated response;
  - CSRF for single-page applications: `XSRF-TOKEN` cookie readable by the page, `X-XSRF-TOKEN` header required on
    `POST`, `PUT`, `PATCH`, `DELETE`.
- Migration `V3`: permission-format constraint, `app_user.last_tenant_id` column.
- CI and release workflows (GitHub Packages, GitHub Release).

### Changed (compared with 1.x)

- **Permissions** in the `domain.resource.action` format, lower case: `authz.rbac.manage`, `authz.rbac.manageglobal`,
  `authz.session.revoke`, `authz.session.revokeglobal` (before: `rbac:manage`, `rbac:manage-global`, ...). The
  permissions reserved for `GLOBAL_ADMIN` are those whose action ends in `global`. `V3` renames the system ones; the
  application's own must be converted by one of its migrations (the constraint is `NOT VALID` on existing rows).
- **Tenant at login**: a user with several tenants enters the last used (or the first), without
  `tenant_selection_required`; the tenant is switched with `POST /bff/tenant`. `?tenant=` on `/bff/login` remains as
  an optional hint.
- **Paths**: `/bff/session` → `/bff/user`, `/bff/logout` → `/logout`; `BffControllers.PUBLIC_PATHS` contains only
  `/bff/login`.
- **`Origin` check**: it now accompanies the CSRF token and rejects only a foreign origin (no longer a missing
  header).
- `AuthorizationResolver.Resolved` and `SessionContext` have the `tenants` fields (and `SessionContext` also `name`);
  `Resolved` keeps a constructor without tenants.

### Fixed

- Session revocation always `501` with Boot 4: the example's configuration used `spring.session.redis.*`, ignored by
  Boot 4; now `spring.session.data.redis.*` (`repository-type: indexed`, `namespace`).

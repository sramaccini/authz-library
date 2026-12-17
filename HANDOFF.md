# HANDOFF — ms-authz (libraries)

Notes for whoever continues the work. Read `README.md` first (modules, contract with the front end, running
locally) and `CHANGELOG.md`. Source of the original requirements:
`docs/architectural_specification_bff_auth_service.md`.
The user is Simone. Technical tone. Everything in the repository is written in English (documentation, code comments,
commit messages, tags, release notes), since 2026-12-04. Exception: the released Flyway migrations
(`authz-rbac/src/main/resources/db/authz/migration/V1`–`V5`) and the demo seeds (`V99`–`V101`) keep their Italian
comments, because Flyway checksums include comments; new migrations are written in English.

## Status

**2026-12-17 — 2.9.0** (first release on Maven Central as well, code and docs in English; 2.8.0 on 2026-11-29:
roles list with the base roles, `base` flag in the admin API; 2.7.0 on 2026-11-25:
operational roles, one at a time, for Quadrava's ADR-28; 2.6.0 on 2026-11-19: user pseudonymization, email from the
IAM claim; 2.5.0 on 2026-11-18: token relay, MPL-2.0 license; 2.4.0 on 2026-11-18: recent login, session rate limit;
2.3.0 on 2026-11-18: the user's sessions, OIDC back-channel logout; 2.2.0 on 2026-11-12: application permissions,
dedicated schema, token access, tenant directory, personal tokens; 2.1.0 on 2026-11-01, 2.0.0 and 2.0.1 on
2026-10-31), groupId and package `com.logicwarez.authz` (the same-day publications with `com.enterprise.authz` 2.0.0
and `it.logicware.authz` 3.0.0 are withdrawn). Repository github.com/sramaccini/authz-library, branch `master`. The
libraries (`authz-session`, `authz-rbac`, `authz-bff`, example `examples/authz-demo-app`) replaced the 1.x services,
deleted at the user's request (they were in `legacy/`; they remain in git history up to commit `0074f15`).

Done on 2026-10-31, at Quadrava's request (`PiattaformaLowCode/docs/handoff-opendevtrack.md`, section "What ms-authz
must adapt", points 1-8; first consumer OpenDevTrack):
1. `POST /logout` → `{"redirect"}`; 2. `/bff/login?return=` with origin check (`400` Problem);
3. `/authz/capabilities` and `/authz/check`; 4. `domain.resource.action` permissions (migration `V3`);
5. `401` without a session, CSRF `XSRF-TOKEN`/`X-XSRF-TOKEN`, `X-Permissions-Version` on every response;
6. `tenants`/`currentTenant` in `/bff/user`, `POST /bff/tenant`, login on the last tenant used;
7. event streams: configuration only (`spring.mvc.async.request-timeout: -1`), documented;
8. `server.forward-headers-strategy=framework` documented, the BFF's public origin allowed as `return`.

Done on 2026-11-12, at OpenDevTrack's request (`OpenDevTrack/docs/README.md`, requests A1-A6; A3 was in 2.1.0):
A1 `PermissionContributor` (`EffectivePermissions` for capabilities, check and version); A2 `authz.rbac.schema`
(`RbacJdbc` qualifies the tables); A4 `authz.bff.bearer` (`BearerTokenFilter`, `TokenAuthentication` a subclass of
`SessionAuthentication` because OpenDevTrack checks `instanceof SessionAuthentication`); A5 `TenantDirectory` and
`authz.rbac.directory.permission`; A6 `authz.rbac.tokens` (migration `V4`, `PersonalAccessTokenVerifier`).

Done on 2026-11-18, OpenDevTrack's request A7 (ASVS 3.3.3, 3.3.4; issue sramaccini/open-devtrack#10):
`/bff/sessions` (`UserSessions`), `authz.bff.backchannel-logout` (`BackChannelLogout`: `sid`/`sub` → user index on
Redis, `jti` used once), `GET /bff/admin/users/{username}/sessions`. Logout token format checked with Keycloak 26
(`typ: logout+jwt`, `sid`, `sub`, `events`).

Done on 2026-11-18 (2.4.0), OpenDevTrack's requests A8 and A9 (ADR-24): `authz.bff.recent-login` and
`/bff/login?max_age=` (`SessionGuards`; `max_age=0` checked on Keycloak 26), `authz.bff.session-rate-limit`.

Done on 2026-11-18 (2.5.0), Quadrava CE's request (reference BFF that forwards to separate services):
`authz.bff.token-relay` and `SessionAccessTokens` (authorized client in `HttpSessionOAuth2AuthorizedClientRepository`,
set on `oauth2Login` by `BffConfigurer`; the `LoginSuccessHandler` does not remove it).

Done on 2026-11-19 (2.6.0), OpenDevTrack's request A10 (GDPR, issue sramaccini/open-devtrack#24): added
`RbacAdminService.forgetUser` (pseudonymizes the tenant's audit log and deletes a user left without roles) and
`findUser` (`Optional`, throws no exception). From Quadrava (2.5.0 checked live): the session's email comes from the
IAM's `email` claim when the resolver does not provide it.

Done on 2026-11-25 (2.7.0), Quadrava CE's request (ADR-28, operational roles): `app_role.is_base` and
`app_user.last_role_code` (migration `V5`), `POST /bff/role`, `operationalRoles`/`currentRole` in `/bff/user`,
`X-Active-Role` from the session's role (`ActiveRoleFilter`), the role in the permissions version. Quadrava's
reference BFF (`reference/bff`) is on 2.7.0.

Done on 2026-11-29 (2.8.0): `GET /authz/roles` with the base roles (`SessionContext.baseRoles`, Quadrava's
`authz.yaml` 0.2.0) and the `base` flag in the role admin API. OpenDevTrack is on 2.8.0.

Done on 2026-12-17 (2.9.0): publication on Maven Central (`central` profile, OpenDevTrack's request A11, issue #29).
Namespace `com.logicwarez` on the Central Portal (DNS TXT on logicwarez.com); the four secrets (`CENTRAL_USERNAME`, `CENTRAL_PASSWORD`,
`MAVEN_GPG_KEY`, `MAVEN_GPG_PASSPHRASE`) are in the repository; signing key `D4963978522EDA77FD7F323D81F9F19C2ECF6A0B`
(public part on keyserver.ubuntu.com). Versions published on Central cannot be removed or replaced.

Checks: 88 tests with `mvn install`. `BffContractTest` and `BffBearerTest` exercise the contract over HTTP;
`RbacPostgresTest`, `RbacSchemaTest`, `BffRedisTest` and `BffBearerRateLimitTest` use real PostgreSQL and Redis with
Testcontainers (Docker needed, otherwise they are skipped); `AdminOpenApiTest` regenerates the OpenAPI definition and
fails if `docs/authz-admin-openapi-spec.json` is out of date. On 2026-10-31, end-to-end test with real Keycloak, Redis
and PostgreSQL and the demo app: Quadrava's `conformance:bff` kit 13/13 with and without a session, last tenant
remembered across two logins, logout with `id_token_hint`, session revocation, delegate escalation blocked. Found and
fixed in the end-to-end test: with Boot 4 the `spring.session.redis.*` properties are ignored (revocation always
answered `501`); `spring.session.data.redis.*` is used instead.

## This machine's environment

- JDK 25: `C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot` (not on the PATH: `java` is 21).
  `export JAVA_HOME="/c/Program Files/Eclipse Adoptium/jdk-25.0.5.8-hotspot"`.
- `TEMP` in short 8.3 form: `export JAVA_TOOL_OPTIONS='-Djdk.net.unixdomain.tmpdir=C:\tmp\ud'` before `mvn`, and
  `-Djdk.net.unixdomain.tmpdir=C:\tmp\ud` to start the app. A machine problem: it does not go in the poms.
- Node is not on the PATH: `~/AppData/Roaming/fnm/node-versions/v24.22.0/installation/node.exe` (for Quadrava's
  kits).
- No `gh` and no Python.
- Containers of other projects run on ports 8180 (Keycloak) and 8090 (`quadrava-runtime`): for end-to-end tests use
  a separate compose project with shifted ports (`docker compose -p authzlib -f docker-compose.yml -f <override>`,
  Keycloak 18180, PostgreSQL 15432, Redis 16379; `.env` with generated test values, gitignored).
- Commits only in the user's name, `Simone Ramaccini <s.ramaccini@gmail.com>` (set in the repo's `git config`: the
  global one has another address): sole author, no `Co-Authored-By` trailer or other attribution, in commits, tags,
  releases, files and notes. Local AI assistant files are in `.gitignore` and are never committed.

## Decisions taken (don't change them without talking to the user)

1. **Libraries to embed**, not services: BFF, RBAC and APIs in the same process; no `X-Session-ID` and no gateway.
2. **Quadrava's contracts**: names and shapes are decided by Quadrava (`contracts/bff.yaml`, `authz.yaml`); ms-authz
   adapts. Quadrava is not to be modified from this repository.
3. **Spring Session on Redis** (`repository-type: indexed`, for revocation), `HttpOnly` cookie, `SameSite=Lax` (the
   return from the IAM is cross-site). Sliding idle timeout plus absolute expiry
   (`authz.bff.session.absolute-timeout`). The SecurityContext is not stored in the session: it is rebuilt from the
   `SessionContext`.
4. **Token-based CSRF** (Spring `csrf.spa()`, readable `XSRF-TOKEN` cookie) plus an `Origin` check as defense in
   depth: a foreign `Origin` gives `403`, a missing `Origin` leaves the decision to the token.
5. **Login return page** only in the `authz.bff.frontend.allowed-origins` origins or the BFF's public origin (no open
   redirect).
6. **Tenant**: the login never asks for the tenant (last used, then the first by code); switching is
   `POST /bff/tenant`, never GET. The switch does not regenerate the session id and keeps the login's absolute expiry.
7. **Permissions** `domain.resource.action`, lower case, no hyphens; those ending in `global` belong only to
   `GLOBAL_ADMIN`. Constraint `ck_permission_code_format` is `NOT VALID` (it does not block existing data in another
   format).
8. **Permissions version**: first 16 hex characters of the SHA-256 of the sorted permissions; `app` in
   `/authz/capabilities` is required but does not filter (as in Quadrava's reference implementation).
9. Unknown, deactivated or role-less user → `access_denied` (no user enumeration).
10. Database access with JdbcClient (no JPA); Flyway with its own history `authz_schema_history`; demo data only in
    the example's `dev` profile (`out-of-order` because the seeds have versions V99+).
11. **RBAC administration**: delegated per-tenant and global administrators; permission catalog only from migrations;
    system roles not modifiable; nobody changes their own account; audit in `rbac_audit` in the same transaction;
    effect at the next login, revocation for an immediate effect.
12. **Logout on the IAM** (RP-initiated, `id_token_hint`): the ID token stays in the session, access and refresh
    tokens don't (unless the token relay is on).
13. **Login rate limiting**: per IP, counter on Redis, fail-open.
14. **Distribution**: GitHub Packages (Maven) from the `release.yml` workflow on a `vX.Y.Z` tag equal to the poms'
    version; the example is not published. groupId and Java package `com.logicwarez.authz` (the user's decision).

## Suggested next steps

1. Retention and protection of the audit log (GDPR).
2. Consider a BOM (`authz-bom`) if there are more than a couple of consuming applications.
3. The development realm's back-channel logout points only to the demo app (`8080`): Keycloak allows one URL per
   client, so an application on another port (Quadrava runtime on `8090`) needs its own or another client.
4. The `type` of the admin API's Problems is still `urn:problem:auth-service:<code>` (the 1.x name): changing it is a
   contract change, to agree with its users.

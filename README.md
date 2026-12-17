# ms-authz — BFF + authorization libraries

**Spring Boot 4.1 / Java 25** libraries to embed in an application (for example a modular monolith) to get OIDC
login with the BFF pattern, a session on Redis and per-tenant RBAC. They follow **Quadrava**'s `bff.yaml` and
`authz.yaml` contracts, so they can serve as the back end of a Quadrava front end.

| Module | Contents |
|---|---|
| `authz-session` | `SessionContext` stored in a standard **Spring Session Data Redis** session; filter and `SessionContextConfigurer` for Spring Security; `AuthorizationResolver` interface |
| `authz-rbac` | RBAC model on PostgreSQL, in-process resolution at login, `/api/v1/admin/**` API, Flyway migrations with their own history table (`authz_schema_history`) |
| `authz-bff` | OIDC login, `/bff/login`, `/bff/user`, `/bff/tenant`, `/bff/role`, `/logout`, `/authz/capabilities`, `/authz/check`, `/authz/roles`, revocation via `/bff/admin/users/{username}/sessions`, CSRF, `Origin` check, login rate limiting |
| `examples/authz-demo-app` | A single deployable that assembles the three libraries (not published) |

What changed in each version: [CHANGELOG.md](CHANGELOG.md).

## Using the libraries in an application

Releases are published on **GitHub Packages**. Maven needs a token even for public packages: a personal access
token (classic) with `read:packages` in `~/.m2/settings.xml`:

```xml
<servers>
    <server>
        <id>github-authz</id>
        <username>GITHUB_USER</username>
        <password>TOKEN_WITH_READ_PACKAGES</password>
    </server>
</servers>
```

From 2.9.0 the libraries are also on **Maven Central** with the same coordinates: there, only the `<dependencies>`
below are needed, without the `<repositories>` block or a token. Earlier versions are on GitHub Packages only.

In the application's `pom.xml`:

```xml
<repositories>
    <repository>
        <id>github-authz</id>
        <url>https://maven.pkg.github.com/sramaccini/authz-library</url>
    </repository>
</repositories>

<dependencies>
    <dependency>
        <groupId>com.logicwarez.authz</groupId>
        <artifactId>authz-bff</artifactId>   <!-- brings authz-session along -->
        <version>2.9.0</version>
    </dependency>
    <dependency>
        <groupId>com.logicwarez.authz</groupId>
        <artifactId>authz-rbac</artifactId>  <!-- optional: RBAC on PostgreSQL -->
        <version>2.9.0</version>
    </dependency>
</dependencies>
```

The libraries are compiled against Spring Boot 4.1.2: the application must use the same 4.1.x line.
In GitHub Actions, `secrets.GITHUB_TOKEN` (with `permissions: packages: read`) is enough as the server password.

Security:

```java
http.with(BffConfigurer.bff(), Customizer.withDefaults())
    .authorizeHttpRequests(auth -> RbacAdminSecurity.adminApi(auth
            .requestMatchers(BffControllers.PUBLIC_PATHS).permitAll())
        .anyRequest().authenticated());
// in the APIs: @PreAuthorize("hasAuthority('tracker.issue.edit')"), @AuthenticationPrincipal SessionContext session
```

Full configuration in [examples/authz-demo-app/src/main/resources/application.yml](examples/authz-demo-app/src/main/resources/application.yml).
Properties not to forget:

- `spring.session.data.redis.repository-type: indexed`: without it, session revocation answers `501`
  (in Boot 4 the old `spring.session.redis.*` properties are ignored);
- `authz.bff.frontend.*`: home page, login error page, return page after logout, application origins;
- `server.forward-headers-strategy: framework`: **only behind a trusted proxy**, see below;
- `spring.mvc.async.request-timeout: -1`: if the application opens event streams, see below.

An application without `authz-rbac` provides its own `AuthorizationResolver` bean.

## Contract with the front end (Quadrava `bff.yaml` 0.3.0, `authz.yaml` 0.1.0)

Checked with Quadrava's kit, 13 checks out of 13, also with a real login on Keycloak:

```bash
npm run conformance:bff -- --bff http://localhost:8080 --return http://localhost:4200/ --cookie "SESSION_ID=..."
```

| Call | Response |
|---|---|
| `GET /bff/login?return=<page>[&tenant=<id>]` | `302` to the IAM, then to the page. `return` must have one of the application origins (`authz.bff.frontend.allowed-origins` or the BFF's public origin), otherwise `400` Problem. With a session already open: `302` straight to the page |
| `GET /bff/user` | `{username, name, email, roles, tenants: [{id, label}], currentTenant, operationalRoles: [{id, label}], currentRole}`; the tenant and operational-role fields only if the user has any; `401` without a session |
| `POST /bff/tenant` `{"tenant": "<id>"}` | `204`; `404` Problem if the tenant is not offered to the user; `400` if missing |
| `POST /bff/role` `{"role": "<id>"}` | `204` with the new `X-Permissions-Version`; `404` Problem if the role is not one of the user's operational roles; `400` if the body is not exactly that |
| `POST /logout` | `200 {"redirect": "<logout on the IAM>"}`: the page navigates there to end the SSO session too |
| `GET /authz/capabilities?app=<app>` | `{permissions, version}` and the `X-Permissions-Version` header; `400` without `app` |
| `POST /authz/check` `{"checks": [{permission, resource?}]}` | `{results: [{permission, resource?, allowed}]}`; at most 200 checks |
| `GET /authz/roles?app=<app>` | `[{id, label, base}]`: the user's roles on the session's tenant, base roles first, then operational ones (`authz.yaml` 0.2.0); `404` Problem without operational roles; `400` without `app` |

Rules for every call:

- **Missing or expired session**: `401`, never a redirect.
- **CSRF**: `XSRF-TOKEN` cookie (not `HttpOnly`) already in the first response; every `POST`, `PUT`, `PATCH`,
  `DELETE` must send it back in the `X-XSRF-TOKEN` header, otherwise `403`. In addition, an `Origin` header that is
  present but foreign to the applications gives `403`.
- **`X-Permissions-Version`** on every authenticated response: it changes when the session's permissions change
  (for example after switching tenant or operational role).
- **Permissions** in the `domain.resource.action` format, lower case (`tracker.issue.edit`). The RBAC schema enforces
  it with a constraint (`ck_permission_code_format`); permissions ending in `global` are reserved for the
  `GLOBAL_ADMIN` system role.
- **Tenant**: at login the user enters the last tenant used (`app_user.last_tenant_id`), otherwise the first by code;
  the user is never asked. The label shown is the tenant's description (`tenant.description`).
- **Operational roles** (optional part of `bff.yaml` 0.6.0, Quadrava's ADR-28): for separation of duties the user
  works with one role at a time. A role with `app_role.is_base = TRUE` (the default: every pre-existing role) always
  applies; those with `FALSE` are operational, and only one is active. The session's permissions are those of the
  base roles plus the active one; without operational roles, those of all roles, as before. At login the user enters
  the last role used (`app_user.last_role_code`), otherwise the first by code; the user is never asked. It is
  switched with `POST /bff/role`, and a tenant switch keeps the role if the user has it there too. The label is the
  role's description. A `role` sent by the page to `/authz/*` is ignored. Requests with a token have no active
  role: they get the permissions of all roles.
- **`X-Active-Role`**: for the application, the header is the session's active role, never the one sent by the page
  (absent without a role and for requests with a token). With the token relay it must be forwarded to the services
  together with the token, because those that enforce separation of duties authorize with the base roles plus that
  role.
- **Event streams** (Quadrava's `live` data source): with BFF and APIs in the same process there is no proxy to
  configure. The API answers `text/event-stream` (for example `SseEmitter` with timeout `0`) and
  `spring.mvc.async.request-timeout: -1` removes the duration limit; no proxy in front must buffer.
- **Behind a proxy** (for example Quadrava's runtime image with `QUADRAVA_BFF_URL`):
  `server.forward-headers-strategy: framework` makes the login callback (`{baseUrl}`) and the `return` check use
  `X-Forwarded-Host` and `X-Forwarded-Proto`. Enable it only if the proxy is trusted and overwrites those headers:
  otherwise a client could forge them (the rate-limiting IP also comes from `X-Forwarded-For`).

Login errors → redirect to `authz.bff.frontend.login-failure-url?error=access_denied|auth_service_unavailable|login_failed`
(`tenant_selection_required` only with an application `AuthorizationResolver` that asks for it).

## Administration of roles and permissions

`/api/v1/admin/**` API of `authz-rbac`, described in [docs/authz-admin-openapi-spec.json](docs/authz-admin-openapi-spec.json).
All calls go through the BFF with the session cookie; writes need the `X-XSRF-TOKEN` header.

The definition is generated by springdoc from the controller and checked by the build (`AdminOpenApiTest`): if the
controller changes and the file does not, `mvn verify` fails. To regenerate it:

```bash
mvn -pl authz-rbac -am test -Dtest=AdminOpenApiTest -Dsurefire.failIfNoSpecifiedTests=false -Dopenapi.update=true
```

springdoc is only a test dependency: applications that also want `/v3/api-docs` add it themselves.

| Who | Permission | Can |
|---|---|---|
| Delegated administrator (`TENANT_ADMIN`) | `authz.rbac.manage`, `authz.session.revoke` | register users, assign/remove roles and revoke sessions **only in the tenant of their own session**, read the audit log of their own tenant |
| Global administrator (`GLOBAL_ADMIN`) | `authz.rbac.manageglobal`, `authz.session.revokeglobal` (+ the above) | everything on every tenant, plus defining roles, creating tenants, activating/deactivating users |

- The permission catalog and the system roles change only through Flyway migrations.
- Nobody can change their own account; roles with `...global` permissions are managed only by the global
  administrator.
- A role's `base` flag (`RoleView`, `RoleCreateRequest`, `RoleUpdateRequest`) says whether it is a base role or an
  operational one; absent on creation: base role; absent on update: unchanged.
- Changes take effect **from the user's next login** (or tenant switch). For an immediate effect:
  `DELETE /bff/admin/users/{username}/sessions`.
- Every change is recorded in `rbac_audit` (who, when, state before and after).
- First global administrator in production: one-off SQL, in the comment at the end of `V2__rbac_administration.sql`.

### Pseudonymizing a user (GDPR, ASVS 8.3.2)

`POST /api/v1/admin/tenants/{tenant}/users/{username}/forget` with `{"pseudonym": "..."}`, or from code
`RbacAdminService.forgetUser(actor, tenant, username, pseudonym)`. The rules are those of `replaceUserRoles` (the
administrator's tenant, never oneself), and the user must have no roles left on the tenant. Remove them first with
`replaceUserRoles` and an empty list, in the same transaction. What it does:

- In the tenant's `rbac_audit` entries the name becomes the pseudonym, both as actor and target and in every JSON
  value equal to the name (also inside lists and objects).
- If the user has no role left on any tenant, the `app_user` row is deleted together with the personal tokens, and
  the name also disappears from the entries without a tenant (tokens, activation). A delegated administrator does not
  delete a user deactivated by the global administrator: the row stays and the response has `userDeleted: false`.
- It writes a `USER_FORGOTTEN` entry that names only the pseudonym.

The response is `{"pseudonym", "tenant", "auditEntries", "userDeleted"}`. The call can be repeated: once the user
is deleted it only updates the tenant's audit log. `findUser(actor, username)` returns an `Optional` and throws no
exception, so it does not mark the caller's transaction rollback-only.

### Session revocation

`DELETE /bff/admin/users/{username}/sessions` immediately ends a user's sessions: with `authz.session.revoke` only
those open on the administrator's tenant, with `authz.session.revokeglobal` all of them.

| Result | Meaning |
|---|---|
| `200` | `{"username": "...", "tenant_id": "TENANT_A" \| null, "revoked_sessions": 2}`; `tenant_id` is `null` for a global revocation |
| `400` | invalid `username` (`^[A-Za-z0-9._@-]{1,150}$`) |
| `401` | the administrator's session is missing or expired |
| `403` | missing permission, missing CSRF token or foreign `Origin` |
| `501` | Spring Session not configured with `repository-type: indexed` |

`GET /bff/admin/users/{username}/sessions` lists them, with the same permissions and the same tenant filter (same
format as `GET /bff/sessions`, `current` always `false`).

### The user's sessions

The signed-in user sees and ends their own sessions (with the session cookie; writes need `X-XSRF-TOKEN`). Requires
`repository-type: indexed`, otherwise `501`.

| Call | Response |
|---|---|
| `GET /bff/sessions` | `[{id, createdAt, lastAccessedAt, ipAddress, userAgent, tenant, current}]`, most recent access first |
| `DELETE /bff/sessions/{id}` | `204`; the current session too (like a logout without leaving the IAM); `404` if it is not the user's |
| `DELETE /bff/sessions` | `204`: ends all the user's sessions except the one making the request |

`id` is a hash of the session identifier: it is not the cookie value and cannot be used to take over the session.
IP (behind a proxy, with `server.forward-headers-strategy`) and user agent are those of the login; sessions opened
before 2.3.0 have them empty.

### Back-channel logout (OIDC)

```yaml
authz.bff.backchannel-logout.enabled: true   # needs Redis with repository-type: indexed
```

The IAM calls `POST /bff/backchannel-logout` (`logout_token` in a form, without cookie or CSRF; it is in
`BffControllers.PUBLIC_PATHS`) when one of its sessions ends, and the BFF ends the linked sessions: those with the
same `sid`, or all those of the `sub` if the token has no `sid`. The logout token is verified with the keys
(`jwk-set-uri`), issuer and client of the login's OIDC registration: signature, `aud`, expiry, the
`http://schemas.openid.net/event/backchannel-logout` event, `jti` used only once, no `nonce`. Responses: `200`;
`400 {"error": "invalid_request"}` for an invalid token.

Keycloak, the BFF's client (the development realm `keycloak/import/enterprise-realm.json` is already set up this
way, for the demo app on `8080`):

- *Backchannel logout URL*: `https://<bff>/bff/backchannel-logout` (reachable from Keycloak: from a container to the
  host, `host.docker.internal`);
- *Backchannel logout session required*: on (puts `sid` in the tokens: only the session that logged out is ended);
- *Front channel logout*: off.

With this configuration the BFF's sessions also end on: logout from another application of the realm, *Sign out* of
a user or a session in the admin console, *Sign out all devices* in the account console, and a password change with
*Sign out from other devices* (required action *Update Password*). To end everything on every password change
without leaving the choice to the user, add a Keycloak event listener (`UPDATE_PASSWORD`) that ends the user's
sessions.

## Optional features

All off unless configured.

### Application permissions

A `PermissionContributor` bean adds permissions the RBAC does not know about (for example a project's roles) and can
decide checks on a resource:

```java
@Bean
PermissionContributor projectRoles(ProjectMembers members) {
    return new PermissionContributor() {
        public Collection<String> permissions(SessionContext s) { return members.permissionsOf(s.username()); }
        public Optional<Boolean> check(SessionContext s, String permission, Resource r) {
            return r.type().equals("project") ? Optional.of(members.allows(s.username(), r.id(), permission))
                                              : Optional.empty();   // the permission set decides
        }
    };
}
```

`/authz/capabilities`, `/authz/check` and `X-Permissions-Version` use the effective set (session + contributors).
`@PreAuthorize` sees only the session's permissions: in services, use `EffectivePermissions`.

### Recent login before sensitive actions

```yaml
authz.bff.recent-login:
  max-age: 15m
  paths:                       # off with an empty list; the method in front is optional
    - /api/v1/admin/**
    - /api/admin/**
    - POST /api/me/tokens
```

On the listed paths, a session authenticated on the IAM more than `max-age` ago gets `401` with the Problem
`{"type": "urn:problem:authz:recent-login-required", "title": "Recent login required", "status": 401,
"maxAge": 900}`; the session stays valid for everything else. The page then sends the user to
`/bff/login?return=<page>&max_age=<seconds>` (it goes through the IAM even with the session open): the IAM asks for
the credentials again if its authentication is older (`max_age=0`: always), and on return the session has the new
authentication time. The time is the ID token's `auth_time` claim (the login time, if missing); sessions opened
before 2.4.0 don't have it and count as old. It applies to browser sessions: requests with a token are not checked.

### Session rate limit

```yaml
authz.bff.session-rate-limit:
  enabled: true
  # paths: ["/api/**"]   max-requests: 600   window: 1m   redis-key-prefix: "authz:ratelimit:session:"
```

A per-user limit (all their sessions together) on requests from browser sessions, counted on Redis: above the
maximum, `429` with `Retry-After`. `/bff/**` is excluded; requests with a token have their own limit
(`authz.bff.bearer.rate-limit`). Without Redis, or with Redis unreachable, nothing is limited.

### Token relay to separate services

```yaml
authz.bff.token-relay:
  enabled: true
  # clock-skew: 60s      # refreshes an access token that expires within this time
```

Normally the BFF drops the access and refresh tokens right after login. With the relay it keeps them in the session
(Redis), to forward requests to separate services that verify the user's token:

```java
// in an application filter or controller, after the security chain
Optional<String> token = sessionAccessTokens.forRequest(request, response);
if (token.isEmpty()) { response.setStatus(401); return; }
forwarded.header("Authorization", "Bearer " + token.get());
```

- An expired (or expiring) token is refreshed with the refresh token, and the new one is saved in the session.
- Empty without a browser session (also for requests with a token), for sessions opened before the relay was
  enabled, and when the refresh fails: refresh token expired or revoked → the client is removed and a new login is
  needed; IAM unreachable → the client stays and a later attempt can succeed.
- The tokens end with the session: logout, revocation, back-channel logout, expiry.
- The session on Redis holds the tokens: protect Redis (private network, authentication, TLS) like a credential
  store. With Keycloak's refresh-token rotation (*Revoke Refresh Token* on), two concurrent refreshes of the same
  session can make the second fail: better leave it off (the default) or allow reuse (*Refresh Token Max Reuse*).
- When forwarding a service's response, don't copy its `X-Permissions-Version` header: the BFF sets it for the front
  end's session, and the service's one would overwrite it.

### Dedicated schema

`authz.rbac.schema: authz`: tables and migration history in the `authz` schema (created if missing), with the
library's queries qualified; useful when the application keeps its own Flyway migrations in the `public` schema.

### Token access (scripts, CI, service accounts)

```yaml
authz.bff.bearer:
  enabled: true
  paths: ["/api/**"]          # the bearer is accepted only here
  allowed-clients: [cli-tools] # allowed azp claims; empty = all clients of the realm
  # issuer-uri: ...            # default: issuer of the OIDC registration
  # tenant-header: X-Tenant
  # rate-limit: {max-requests: 600, window: 1m}
```

The token is an IAM access token (`preferred_username` must exist as an active RBAC user; for a Keycloak service
account it is `service-account-<client>`) or a `pat_…` personal token. The tenant comes from `X-Tenant`, otherwise
it is the last one the user used. No session, no CSRF; cookie and token together give `400`. Results: `401` invalid
or expired token, `403` user or tenant not authorized, `429` above the per-user limit (counted on Redis; without
Redis the limit does not apply). In code, the `Authentication` is a `TokenAuthentication`.

### Tenant directory

`TenantDirectory` (an `authz-rbac` bean) finds the active users with a role on the tenant, for pickers and mentions.
With `authz.rbac.directory.permission: tracker.user.read` there is also `GET /api/v1/directory/users?q=mar&limit=20`
→ `[{username, email}]` on the session's tenant (`403` without the permission).

### Personal access tokens

`authz.rbac.tokens.enabled: true` (`max-per-user: 20`, `max-days: 366`):

| Call | Response |
|---|---|
| `GET /api/v1/tokens` | the user's non-revoked tokens: `{id, name, hint, createdAt, expiresAt, lastUsedAt}` |
| `POST /api/v1/tokens` `{"name": "CI", "expiresInDays": 90}` | `201` with `token` in clear text, the only time; `409` above the maximum |
| `DELETE /api/v1/tokens/{id}` | `204`; `404` if it is not one of the user's tokens |

They can only be managed from a browser session (`403` with a token). The database holds only the SHA-256.

## Development and running locally

```bash
cp .env.example .env   # then replace the placeholders
docker compose up -d   # PostgreSQL 17, Redis 7.4, Keycloak 26 ("enterprise" realm imported)
mvn install            # build and test the libraries and the example
```

The integration tests start a PostgreSQL 17 with Testcontainers (`RbacPostgresTest`: migrations, resolution at
login, administration rules, audit) and a Redis 7.4 (`BffRedisTest`: indexed session, revocation, sessions from
another version). They need Docker running; without Docker they are skipped and the other tests still run.

```bash
set -a; . ./.env; set +a
IAM_CLIENT_SECRET="$BFF_CLIENT_SECRET" java -jar examples/authz-demo-app/target/authz-demo-app-2.9.0.jar --spring.profiles.active=dev
```

Demo users (password `DEMO_USER_PASSWORD` from `.env`): `mario.rossi` (TENANT_A), `anna.bianchi` (TENANT_A and
TENANT_B), `admin.tenant.a` (delegated administrator of TENANT_A), `admin.globale` (global administrator).
The realm import uses `OVERWRITE_EXISTING`: changes made by hand in the Keycloak console are lost when the container
restarts. The `bff-gateway` client accepts the return from login on `http://localhost:8080` (demo app) and
`http://localhost:8090` (Quadrava's runtime image in front of the BFF); after a realm change, restart the Keycloak
container.

Main variables: `IAM_ISSUER_URI`, `IAM_CLIENT_ID`, `IAM_CLIENT_SECRET`, `AUTH_DB_URL`, `AUTH_DB_USER`,
`AUTH_DB_PASSWORD`, `REDIS_HOST`, `REDIS_PORT`, `REDIS_PASSWORD`, `FRONTEND_URL`, `FORWARD_HEADERS_STRATEGY`.

**Windows**: if startup fails with `Unable to establish loopback connection` (NIO selector), the temp folder has a
short 8.3 path where the JDK cannot create the AF_UNIX socket: start with `-Djdk.net.unixdomain.tmpdir=C:\tmp\ud`
(an existing folder) and, for the tests, `JAVA_TOOL_OPTIONS=-Djdk.net.unixdomain.tmpdir=C:\tmp\ud`.

## Release

1. Version in the poms (`mvn versions:set -DnewVersion=X.Y.Z -DgenerateBackupPoms=false`) and a `## [X.Y.Z]` section
   in the CHANGELOG, in one commit on `master`.
2. `git tag vX.Y.Z && git push origin master vX.Y.Z`.
3. The [release.yml](.github/workflows/release.yml) workflow checks that the tag matches the poms, runs the tests,
   publishes the libraries on GitHub Packages and creates the GitHub Release with the CHANGELOG notes and the jars.
   If the Central Portal secrets are present, it also publishes them on Maven Central with the same coordinates
   (`central` profile: sources, javadoc, GPG signatures).
4. Move `master` to the next `-SNAPSHOT` version.

Maven Central, one-off:

1. Create an account on central.sonatype.com and verify the `com.logicwarez` namespace with a DNS TXT record on
   `logicwarez.com`.
2. Generate a user token on the portal and a GPG key, and publish the public key on a keyserver
   (`keyserver.ubuntu.com` or `keys.openpgp.org`).
3. In the repository secrets: `CENTRAL_USERNAME` and `CENTRAL_PASSWORD` (the portal token), `MAVEN_GPG_KEY` (the
   private key in armored format) and `MAVEN_GPG_PASSPHRASE`.

Without the secrets, the workflow skips the Maven Central step.

## Choices to validate before production

- **RBAC audit**: define retention of and access to the `rbac_audit` log (GDPR).
- **IAM logout**: the post-logout redirect URI must be registered on the IAM client. A logout started elsewhere
  (another application, the IAM console) ends the BFF's sessions only with the back-channel logout enabled (see
  above).
- **JDK serialization** of session attributes (`TolerantSessionSerializer`): an upgrade that changes the classes in
  the session ends the open sessions, without errors (the unreadable attribute is ignored and the user logs in
  again).

## License

[Mozilla Public License 2.0](LICENSE).

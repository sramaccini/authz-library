package com.logicwarez.authz.bff;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

import com.logicwarez.authz.session.AuthorizationResolver;
import com.logicwarez.authz.session.SessionContext;
import com.logicwarez.authz.session.UserNotAuthorizedException;
import com.fasterxml.jackson.annotation.JsonInclude;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Endpoints of Quadrava's BFF contract (contracts/bff.yaml): login entry, current user, tenant and operational role
 * switch, logout; plus session revocation for administration.
 */
public final class BffControllers {

    /** Paths to leave public in the application's SecurityFilterChain. */
    public static final String[] PUBLIC_PATHS = {"/bff/login", BackChannelLogout.PATH};

    private static final Pattern TENANT = Pattern.compile("^[A-Za-z0-9_-]{1,50}$");
    private static final Pattern USERNAME = Pattern.compile("^[A-Za-z0-9._@-]{1,150}$");

    private BffControllers() {
    }

    static ResponseEntity<ProblemDetail> problem(HttpStatus status, String detail) {
        return ResponseEntity.of(ProblemDetail.forStatusAndDetail(status, detail)).build();
    }

    @RestController
    public static class LoginController {

        private final String registrationId;
        private final URI home;
        private final LoginSupport.Origins origins;

        public LoginController(BffProperties properties, LoginSupport.Origins origins) {
            this.registrationId = properties.oidc().registrationId();
            this.home = properties.frontend().loginSuccessUrl();
            this.origins = origins;
        }

        /**
         * Starts the OIDC login and, once logged in, goes back to {@code return} (application pages only: no
         * open redirect). With a session already open it goes back at once. The optional tenant is
         * remembered until the return from the IAM; without it, the resolver picks the last used. With {@code max_age}
         * (seconds) the login always goes through the IAM, which asks for the credentials again if its authentication
         * is older: needed after a {@code 401} of type recent-login-required.
         */
        @GetMapping("/bff/login")
        public ResponseEntity<?> login(@RequestParam(name = "return", required = false) String returnTo,
                                       @RequestParam(required = false) String tenant,
                                       @RequestParam(name = "max_age", required = false) String maxAge,
                                       HttpServletRequest request) {
            Long seconds = null;
            if (maxAge != null) {
                seconds = maxAge.matches("^[0-9]{1,9}$") ? Long.valueOf(maxAge) : null;
                if (seconds == null) {
                    return problem(HttpStatus.BAD_REQUEST, "Invalid max_age");
                }
            }
            Optional<String> target = Optional.empty();
            if (returnTo != null) {
                target = origins.applicationUrl(returnTo, request);
                if (target.isEmpty()) {
                    return problem(HttpStatus.BAD_REQUEST, "Return page not allowed");
                }
            }
            if (tenant != null && !TENANT.matcher(tenant).matches()) {
                return problem(HttpStatus.BAD_REQUEST, "Invalid tenant");
            }
            if (tenant == null && seconds == null && SessionContext.from(request).isPresent()) {
                return ResponseEntity.status(HttpStatus.FOUND).location(target.map(URI::create).orElse(home)).build();
            }
            HttpSession session = request.getSession();
            // with max_age the IAM asks for the credentials again if its session is older (recent login)
            if (seconds != null) {
                session.setAttribute(SessionGuards.MAX_AGE, seconds);
            } else {
                session.removeAttribute(SessionGuards.MAX_AGE);
            }
            if (tenant != null) {
                session.setAttribute(LoginSupport.TENANT_HINT, tenant);
            } else {
                session.removeAttribute(LoginSupport.TENANT_HINT);
            }
            if (target.isPresent()) {
                session.setAttribute(LoginSupport.RETURN_TO, target.get());
            } else {
                session.removeAttribute(LoginSupport.RETURN_TO);
            }
            return ResponseEntity.status(HttpStatus.FOUND)
                    .location(URI.create(request.getContextPath() + "/oauth2/authorization/" + registrationId))
                    .build();
        }
    }

    @RestController
    public static class SessionController {

        private static final Logger log = LoggerFactory.getLogger(SessionController.class);

        private final LoginSupport.IamLogout iamLogout;
        private final AuthorizationResolver resolver;
        private final EffectivePermissions permissions;

        public SessionController(LoginSupport.IamLogout iamLogout, AuthorizationResolver resolver,
                                 EffectivePermissions permissions) {
            this.iamLogout = iamLogout;
            this.resolver = resolver;
            this.permissions = permissions;
        }

        /** The session's user for the UI: no tokens, no session identifier, no permissions. */
        @GetMapping("/bff/user")
        public UserView user(@AuthenticationPrincipal SessionContext session) {
            return UserView.of(session);
        }

        /**
         * Moves the session to another of the tenants offered to the user: roles and permissions are resolved again,
         * the absolute expiry stays that of the login. POST with a CSRF token, never GET.
         */
        @PostMapping("/bff/tenant")
        public ResponseEntity<?> switchTenant(@RequestBody TenantSelection body,
                                              @AuthenticationPrincipal SessionContext current,
                                              HttpServletRequest request) {
            if (body == null || body.tenant() == null || body.tenant().isBlank()) {
                return problem(HttpStatus.BAD_REQUEST, "Missing tenant");
            }
            if (!current.offersTenant(body.tenant())) {
                return problem(HttpStatus.NOT_FOUND, "Tenant not offered to the user");
            }
            AuthorizationResolver.Resolved resolved;
            try {
                // the same operational role, if the user also has it on the new tenant
                resolved = resolver.resolve(current.username(), body.tenant(), current.currentRole());
            } catch (UserNotAuthorizedException e) {
                return problem(HttpStatus.NOT_FOUND, "Tenant not offered to the user");
            } catch (RuntimeException e) {
                log.error("Tenant switch failed for {}: {}", current.username(), e.toString());
                return problem(HttpStatus.SERVICE_UNAVAILABLE, "Service temporarily unavailable");
            }
            request.getSession().setAttribute(SessionContext.ATTRIBUTE, sessionOf(resolved, current));
            log.info("Tenant switch: user={} tenant={}", resolved.username(), resolved.tenantId());
            return ResponseEntity.noContent().build();
        }

        /**
         * Activates another of the operational roles offered to the user (Quadrava's ADR-28): the permissions are
         * resolved again, for the base roles plus the chosen one, and their version changes; tenant and absolute expiry
         * stay.
         * POST with a CSRF token, never GET. The body is exactly {@code {"role": "<id>"}}.
         */
        @PostMapping("/bff/role")
        public ResponseEntity<?> switchRole(@RequestBody Map<String, Object> body,
                                            @AuthenticationPrincipal SessionContext current,
                                            HttpServletRequest request, HttpServletResponse response) {
            if (body == null || body.size() != 1 || !(body.get("role") instanceof String role) || role.isBlank()) {
                return problem(HttpStatus.BAD_REQUEST, "The body is {\"role\": \"<id>\"}");
            }
            if (!current.offersRole(role)) {
                return problem(HttpStatus.NOT_FOUND, "Role not offered to the user");
            }
            AuthorizationResolver.Resolved resolved;
            try {
                resolved = resolver.resolve(current.username(), current.tenantId(), role);
            } catch (UserNotAuthorizedException e) {
                return problem(HttpStatus.NOT_FOUND, "Role not offered to the user");
            } catch (RuntimeException e) {
                log.error("Role switch failed for {}: {}", current.username(), e.toString());
                return problem(HttpStatus.SERVICE_UNAVAILABLE, "Service temporarily unavailable");
            }
            // role removed in the meantime: the session stays as it was
            if (!role.equals(resolved.currentRole())) {
                return problem(HttpStatus.NOT_FOUND, "Role not offered to the user");
            }
            SessionContext next = sessionOf(resolved, current);
            request.getSession().setAttribute(SessionContext.ATTRIBUTE, next);
            // the permissions version of the new role (the version filter wrote the previous one)
            response.setHeader(AuthzController.VERSION_HEADER, permissions.version(next));
            log.info("Role switch: user={} tenant={} role={}", resolved.username(), resolved.tenantId(), role);
            return ResponseEntity.noContent().build();
        }

        /** The session with roles and permissions resolved again; name, login email and absolute expiry stay. */
        private static SessionContext sessionOf(AuthorizationResolver.Resolved resolved, SessionContext current) {
            return new SessionContext(resolved.username(), current.name(),
                    resolved.email() != null ? resolved.email() : current.email(), resolved.tenantId(),
                    resolved.tenants(), resolved.roles(), resolved.permissions(), current.createdAt(),
                    current.expiresAt(), resolved.operationalRoles(), resolved.currentRole(),
                    resolved.baseRoles());
        }

        @ExceptionHandler(HttpMessageNotReadableException.class)
        ResponseEntity<ProblemDetail> unreadable() {
            return problem(HttpStatus.BAD_REQUEST, "Invalid request body");
        }

        /**
         * Closes the session (Spring Session deletes the key on Redis and expires the cookie) and answers with
         * the logout address on the IAM, which the page navigates to in order to close the SSO too.
         */
        @PostMapping("/logout")
        public LogoutResult logout(HttpServletRequest request) {
            HttpSession session = request.getSession(false);
            String idToken = null;
            if (session != null) {
                idToken = session.getAttribute(LoginSupport.ID_TOKEN) instanceof String t ? t : null;
                session.invalidate();
            }
            return new LogoutResult(iamLogout.logoutUrl(idToken));
        }

        public record TenantSelection(String tenant) {
        }

        public record LogoutResult(String redirect) {
        }

        /**
         * User schema of contracts/bff.yaml; tenants and currentTenant missing if the application does not manage them,
         * operationalRoles and currentRole if the user has no operational roles.
         */
        @JsonInclude(JsonInclude.Include.NON_EMPTY)
        public record UserView(String username, String name, String email, List<String> roles,
                               List<SessionContext.Tenant> tenants, String currentTenant,
                               List<SessionContext.Role> operationalRoles, String currentRole) {

            static UserView of(SessionContext s) {
                return new UserView(s.username(), s.name(), s.email(), s.roles(), s.tenants(), s.tenantId(),
                        s.operationalRoles(), s.currentRole());
            }
        }
    }

    /**
     * Immediate revocation of a user's sessions, with Spring Session's standard index by username
     * ("indexed" repository). authz.session.revoke: only the sessions on the administrator's tenant;
     * authz.session.revokeglobal: all of them.
     */
    @RestController
    public static class SessionAdminController {

        public static final String REVOKE = "authz.session.revoke";
        public static final String REVOKE_GLOBAL = "authz.session.revokeglobal";

        private final ObjectProvider<FindByIndexNameSessionRepository<? extends Session>> sessions;

        public SessionAdminController(ObjectProvider<FindByIndexNameSessionRepository<? extends Session>> sessions) {
            this.sessions = sessions;
        }

        /** The user's open sessions, with the same rules as revocation: the administrator's tenant or all. */
        @GetMapping("/bff/admin/users/{username}/sessions")
        public ResponseEntity<?> list(@PathVariable String username, @AuthenticationPrincipal SessionContext admin) {
            if (!USERNAME.matcher(username).matches()) {
                return ResponseEntity.badRequest().build();
            }
            boolean global = admin.hasPermission(REVOKE_GLOBAL);
            if (!global && !admin.hasPermission(REVOKE)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
            }
            FindByIndexNameSessionRepository<? extends Session> repository = sessions.getIfAvailable();
            if (repository == null) {
                return UserSessions.unavailable();
            }
            return ResponseEntity.ok(UserSessions.views(repository.findByPrincipalName(username), null).stream()
                    .filter(s -> global || Objects.equals(s.tenant(), admin.tenantId()))
                    .toList());
        }

        @DeleteMapping("/bff/admin/users/{username}/sessions")
        public ResponseEntity<?> revoke(@PathVariable String username, @AuthenticationPrincipal SessionContext admin) {
            if (!USERNAME.matcher(username).matches()) {
                return ResponseEntity.badRequest().build();
            }
            boolean global = admin.hasPermission(REVOKE_GLOBAL);
            if (!global && !admin.hasPermission(REVOKE)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
            }
            FindByIndexNameSessionRepository<? extends Session> repository = sessions.getIfAvailable();
            if (repository == null) {
                return problem(HttpStatus.NOT_IMPLEMENTED,
                        "Revocation unavailable: set spring.session.data.redis.repository-type=indexed");
            }
            int revoked = 0;
            for (Map.Entry<String, ? extends Session> entry : repository.findByPrincipalName(username).entrySet()) {
                SessionContext target = entry.getValue().getAttribute(SessionContext.ATTRIBUTE);
                if (global || (target != null && Objects.equals(target.tenantId(), admin.tenantId()))) {
                    repository.deleteById(entry.getKey());
                    revoked++;
                }
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("username", username);
            body.put("tenant_id", global ? null : admin.tenantId());
            body.put("revoked_sessions", revoked);
            return ResponseEntity.ok(body);
        }
    }
}

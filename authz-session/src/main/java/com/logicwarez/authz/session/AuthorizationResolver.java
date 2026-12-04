package com.logicwarez.authz.session;

import java.util.List;

/**
 * Resolves a user's roles and permissions at login and on a tenant switch. Implemented in-process by
 * {@code authz-rbac}; an application can provide its own (for example a client towards a remote service).
 */
public interface AuthorizationResolver {

    /**
     * @param requestedTenant tenant chosen by the user, null if not given: the resolver picks one
     *                        (for example the last used) without asking
     * @throws UserNotAuthorizedException       unknown or deactivated user, or no roles (on the requested tenant)
     * @throws TenantSelectionRequiredException the resolver cannot pick the tenant (application resolvers)
     */
    Resolved resolve(String username, String requestedTenant);

    /**
     * Like {@link #resolve(String, String)}, with a preferred operational role (Quadrava's ADR-28): the resolver
     * activates it if the user has it on the tenant, otherwise it picks one (for example the last used) without asking.
     * The default implementation ignores the role: a resolver without operational roles.
     *
     * @param preferredRole operational role chosen by the user, null if not given
     */
    default Resolved resolve(String username, String requestedTenant, String preferredRole) {
        return resolve(username, requestedTenant);
    }

    /**
     * Like {@link #resolve}, for a request with a token (access without a session, repeated on every request): with
     * no side effects, in particular without changing the tenant the user will enter at the next login. The default
     * implementation calls {@link #resolve}.
     */
    default Resolved resolveForToken(String username, String requestedTenant) {
        return resolve(username, requestedTenant);
    }

    /**
     * @param tenants          tenants the user can work on, including {@code tenantId}; empty if the
     *                         application does not manage tenants (the BFF then does not offer the switch)
     * @param operationalRoles the user's operational roles on the tenant, one at a time; empty if none (the BFF then
     *                         does not offer the role switch, and the permissions are those of all roles)
     * @param currentRole      active operational role, among {@code operationalRoles}: the permissions are those of
     *                         the base roles plus this one. Null without operational roles
     * @param baseRoles        the user's base roles on the tenant, with labels, for {@code GET /authz/roles};
     *                         empty if the resolver does not provide them (the list then uses the codes in
     *                         {@code roles})
     */
    record Resolved(String username, String email, String tenantId, List<SessionContext.Tenant> tenants,
                    List<String> roles, List<String> permissions, List<SessionContext.Role> operationalRoles,
                    String currentRole, List<SessionContext.Role> baseRoles) {

        public Resolved {
            tenants = tenants == null ? List.of() : List.copyOf(tenants);
            operationalRoles = operationalRoles == null ? List.of() : List.copyOf(operationalRoles);
            baseRoles = baseRoles == null ? List.of() : List.copyOf(baseRoles);
        }

        /** Without the labels of the base roles (2.7.0). */
        public Resolved(String username, String email, String tenantId, List<SessionContext.Tenant> tenants,
                        List<String> roles, List<String> permissions, List<SessionContext.Role> operationalRoles,
                        String currentRole) {
            this(username, email, tenantId, tenants, roles, permissions, operationalRoles, currentRole, List.of());
        }

        /** Without operational roles. */
        public Resolved(String username, String email, String tenantId, List<SessionContext.Tenant> tenants,
                        List<String> roles, List<String> permissions) {
            this(username, email, tenantId, tenants, roles, permissions, List.of(), null, List.of());
        }

        /** Without the list of tenants (tenant switch not offered). */
        public Resolved(String username, String email, String tenantId, List<String> roles, List<String> permissions) {
            this(username, email, tenantId, List.of(), roles, permissions);
        }
    }
}

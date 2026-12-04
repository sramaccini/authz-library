package com.logicwarez.authz.rbac.service;

import com.logicwarez.authz.session.UserNotAuthorizedException;
import com.logicwarez.authz.rbac.repository.AuthorizationRepository;
import com.logicwarez.authz.rbac.repository.AuthorizationRepository.ActiveUser;
import com.logicwarez.authz.rbac.repository.AuthorizationRepository.GrantRow;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collections;
import java.util.List;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;

@Service
public class AuthorizationService {

    private final AuthorizationRepository repository;

    public AuthorizationService(AuthorizationRepository repository) {
        this.repository = repository;
    }

    /**
     * Resolves the user's roles and permissions and remembers the chosen tenant for the next login.
     * Tenant choice: the requested tenant (if the user has roles on it), otherwise the last used,
     * otherwise the first by code. Login never asks for the tenant: it is switched later (POST /bff/tenant).
     */
    @Transactional
    public AuthorizationContext resolve(String username, String requestedTenant) {
        return resolve(username, requestedTenant, true);
    }

    /**
     * Like {@link #resolve(String, String)}, with a preferred operational role (Quadrava's ADR-28). If the user has
     * operational roles on the tenant, one of them is active: the preferred one if the user has it, otherwise the last
     * used, otherwise the first by code; the permissions are those of the base roles plus the active one, which is
     * remembered for the next login. Without operational roles, the permissions of all roles, as before.
     *
     * @param preferredRole role chosen by the user (POST /bff/role, or the session's one on a tenant switch),
     *                      null if not given
     */
    @Transactional
    public AuthorizationContext resolve(String username, String requestedTenant, String preferredRole) {
        return resolve(username, requestedTenant, preferredRole, true);
    }

    /**
     * @param remember remember tenant and operational role for the next login; false for requests with a
     *                 token, which are resolved on every call and do not change the tenant the user enters with from
     *                 the browser. A request with a token has no active role: it has the permissions of all roles
     */
    @Transactional
    public AuthorizationContext resolve(String username, String requestedTenant, boolean remember) {
        return resolve(username, requestedTenant, null, remember);
    }

    private AuthorizationContext resolve(String username, String requestedTenant, String preferredRole,
                                         boolean remember) {
        ActiveUser user = repository.findActiveUser(username)
                .orElseThrow(() -> new UserNotAuthorizedException("User not found or not active"));

        List<GrantRow> grants = repository.findGrants(user.id());
        SortedMap<String, String> tenants = new TreeMap<>();
        for (GrantRow grant : grants) {
            String label = grant.tenantLabel() == null || grant.tenantLabel().isBlank()
                    ? grant.tenantId() : grant.tenantLabel();
            tenants.putIfAbsent(grant.tenantId(), label);
        }

        if (tenants.isEmpty()) {
            throw new UserNotAuthorizedException("No roles assigned");
        }

        String tenant = selectTenant(requestedTenant, user.lastTenantId(), tenants);
        if (remember) {
            repository.updateLastTenant(user.id(), tenant);
        }

        SortedSet<String> roles = new TreeSet<>();
        SortedMap<String, String> operational = new TreeMap<>();
        SortedMap<String, String> base = new TreeMap<>();
        for (GrantRow grant : grants) {
            if (grant.tenantId().equals(tenant)) {
                roles.add(grant.roleCode());
                if (remember) {
                    String label = grant.roleLabel() == null || grant.roleLabel().isBlank()
                            ? grant.roleCode() : grant.roleLabel();
                    (grant.baseRole() ? base : operational).putIfAbsent(grant.roleCode(), label);
                }
            }
        }
        String active = selectRole(preferredRole, user.lastRole(), operational);
        if (active != null) {
            repository.updateLastRole(user.id(), active);
        }

        SortedSet<String> permissions = new TreeSet<>();
        for (GrantRow grant : grants) {
            boolean granted = active == null || grant.baseRole() || grant.roleCode().equals(active);
            if (grant.tenantId().equals(tenant) && granted && grant.permissionCode() != null) {
                permissions.add(grant.permissionCode());
            }
        }

        return new AuthorizationContext(user.username(), user.email(), tenant,
                Collections.unmodifiableSortedSet(roles),
                Collections.unmodifiableSortedSet(permissions),
                Collections.unmodifiableSortedMap(tenants),
                Collections.unmodifiableSortedMap(operational), active,
                Collections.unmodifiableSortedMap(operational.isEmpty() ? new TreeMap<>() : base));
    }

    /** The preferred role if the user has it, otherwise the last used, otherwise the first; null without roles. */
    private static String selectRole(String preferredRole, String lastRole, SortedMap<String, String> operational) {
        if (operational.isEmpty()) {
            return null;
        }
        if (preferredRole != null && operational.containsKey(preferredRole)) {
            return preferredRole;
        }
        if (lastRole != null && operational.containsKey(lastRole)) {
            return lastRole;
        }
        return operational.firstKey();
    }

    private static String selectTenant(String requestedTenant, String lastTenant, SortedMap<String, String> tenants) {
        if (requestedTenant != null && !requestedTenant.isBlank()) {
            if (!tenants.containsKey(requestedTenant)) {
                throw new UserNotAuthorizedException("No roles on the requested tenant");
            }
            return requestedTenant;
        }
        if (lastTenant != null && tenants.containsKey(lastTenant)) {
            return lastTenant;
        }
        return tenants.firstKey();
    }
}

package com.logicwarez.authz.session;

import java.io.Serial;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

/**
 * The user's security context, stored as an attribute of the HTTP session (Spring Session on Redis) at the end
 * of the login. It replaces the {@code session:<SESSION_ID>} payload written by hand by the old BFF.
 *
 * @param name      full name to display (the IAM's "name" claim), null if missing
 * @param tenants   tenants the user can work on, including the session's one; empty if not managed
 * @param expiresAt absolute expiry: the session expires on inactivity (Spring Session's standard timeout)
 *                  or at this time, even if the user stays active
 * @param operationalRoles operational roles the user can choose, one at a time (Quadrava's ADR-28); empty
 *                  if the user has none: the permissions are then those of all their roles
 * @param currentRole active operational role: the permissions are those of the base roles plus this one; null
 *                  without operational roles
 * @param baseRoles the user's base roles on the tenant, with labels: they always apply, next to the active
 *                  operational role; for {@code GET /authz/roles}. Empty without operational roles or if the
 *                  resolver does not provide them
 */
public record SessionContext(String username,
                             String name,
                             String email,
                             String tenantId,
                             List<Tenant> tenants,
                             List<String> roles,
                             List<String> permissions,
                             Instant createdAt,
                             Instant expiresAt,
                             List<Role> operationalRoles,
                             String currentRole,
                             List<Role> baseRoles) implements Serializable {

    // Unchanged with the operational roles: a record is deserialized by field name, and the fields missing in a session
    // written by the previous version are null (no operational role).
    @Serial
    private static final long serialVersionUID = 2L;

    /** Name of the session attribute that holds the context. */
    public static final String ATTRIBUTE = SessionContext.class.getName();

    /** Tenant offered to the user: identifier and name to display. */
    public record Tenant(String id, String label) implements Serializable {

        @Serial
        private static final long serialVersionUID = 1L;
    }

    public SessionContext {
        tenants = tenants == null ? List.of() : List.copyOf(tenants);
        roles = roles == null ? List.of() : List.copyOf(roles);
        permissions = permissions == null ? List.of() : List.copyOf(permissions);
        operationalRoles = operationalRoles == null ? List.of() : List.copyOf(operationalRoles);
        baseRoles = baseRoles == null ? List.of() : List.copyOf(baseRoles);
    }

    /** Without operational roles. */
    public SessionContext(String username, String name, String email, String tenantId, List<Tenant> tenants,
                          List<String> roles, List<String> permissions, Instant createdAt, Instant expiresAt) {
        this(username, name, email, tenantId, tenants, roles, permissions, createdAt, expiresAt, List.of(), null);
    }

    /** Without the labels of the base roles (2.7.0). */
    public SessionContext(String username, String name, String email, String tenantId, List<Tenant> tenants,
                          List<String> roles, List<String> permissions, Instant createdAt, Instant expiresAt,
                          List<Role> operationalRoles, String currentRole) {
        this(username, name, email, tenantId, tenants, roles, permissions, createdAt, expiresAt, operationalRoles,
                currentRole, List.of());
    }

    /** A role of the user (operational or base): identifier and name to display. */
    public record Role(String id, String label) implements Serializable {

        @Serial
        private static final long serialVersionUID = 1L;
    }

    public boolean hasPermission(String permission) {
        return permissions.contains(permission);
    }

    public boolean offersTenant(String tenant) {
        return tenants.stream().anyMatch(t -> t.id().equals(tenant));
    }

    public boolean offersRole(String role) {
        return operationalRoles.stream().anyMatch(r -> r.id().equals(role));
    }

    public boolean isExpiredAt(Instant now) {
        return expiresAt != null && !now.isBefore(expiresAt);
    }

    /**
     * Permissions version (the X-Permissions-Version header of Quadrava's contract): it changes when the
     * permissions change, for example after a tenant switch, or with the operational role; equal for equal sets.
     */
    public String permissionsVersion() {
        return versionOf(permissions, currentRole);
    }

    /** Version of a set of permissions, without an operational role. */
    public static String versionOf(Collection<String> permissions) {
        return versionOf(permissions, null);
    }

    /**
     * Version of a set of permissions with the active operational role (same rule as
     * {@link #permissionsVersion()}): two roles with the same permissions give different versions, so the UI sees
     * the switch. Without a role it is the usual one.
     */
    public static String versionOf(Collection<String> permissions, String role) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            String joined = String.join("\n", permissions.stream().sorted().distinct().toList());
            if (role != null) {
                joined = "role:" + role + "\n" + joined;
            }
            return HexFormat.of().formatHex(digest.digest(joined.getBytes(StandardCharsets.UTF_8)), 0, 8);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Context of the current session, without creating a new one. */
    public static Optional<SessionContext> from(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        return session == null ? Optional.empty() : from(session);
    }

    public static Optional<SessionContext> from(HttpSession session) {
        return session.getAttribute(ATTRIBUTE) instanceof SessionContext context
                ? Optional.of(context) : Optional.empty();
    }
}

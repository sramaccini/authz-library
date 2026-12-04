package com.logicwarez.authz.rbac.service;

import java.util.Collections;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;

/**
 * Authorization context resolved for a user on a tenant.
 *
 * @param availableTenants tenants the user has roles on: code -> label to display
 * @param operationalRoles the user's operational roles on the tenant: code -> label to display; empty if none
 * @param currentRole      active operational role, null without operational roles: {@code permissions} are those of
 *                         the base roles plus this one
 */
public record AuthorizationContext(
        String username,
        String email,
        String tenantId,
        SortedSet<String> roles,
        SortedSet<String> permissions,
        SortedMap<String, String> availableTenants,
        SortedMap<String, String> operationalRoles,
        String currentRole,
        SortedMap<String, String> baseRoles) {

    public AuthorizationContext {
        operationalRoles = operationalRoles == null
                ? Collections.unmodifiableSortedMap(new TreeMap<>()) : operationalRoles;
        baseRoles = baseRoles == null ? Collections.unmodifiableSortedMap(new TreeMap<>()) : baseRoles;
    }

    /** Without the labels of the base roles (2.7.0). */
    public AuthorizationContext(String username, String email, String tenantId, SortedSet<String> roles,
                                SortedSet<String> permissions, SortedMap<String, String> availableTenants,
                                SortedMap<String, String> operationalRoles, String currentRole) {
        this(username, email, tenantId, roles, permissions, availableTenants, operationalRoles, currentRole, null);
    }

    /** Without operational roles. */
    public AuthorizationContext(String username, String email, String tenantId, SortedSet<String> roles,
                                SortedSet<String> permissions, SortedMap<String, String> availableTenants) {
        this(username, email, tenantId, roles, permissions, availableTenants, null, null, null);
    }
}

package com.logicwarez.authz.session;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

/**
 * Extension point for permissions the per-tenant RBAC does not know about, for example those that depend on a
 * project. One or more beans of the application; without any, {@code /authz/capabilities} and {@code /authz/check}
 * use only the session's permissions.
 * <ul>
 *   <li>{@link #permissions} is added to the session's permissions in {@code /authz/capabilities} and in the
 *       permissions version ({@code X-Permissions-Version}), which is computed on every authenticated response: it
 *       must be fast (in memory or with an application cache).</li>
 *   <li>{@link #check} decides the {@code /authz/check} checks that have a resource; the first contributor that
 *       answers decides, otherwise the session's permission applies.</li>
 * </ul>
 * It concerns the contract with the UI: the application's APIs still do their own checks.
 */
public interface PermissionContributor {

    /** The user's additional permissions, independent of any resource. */
    default Collection<String> permissions(SessionContext session) {
        return List.of();
    }

    /**
     * @param resource the resource of the check, never null
     * @return the decision, empty if the contributor is not concerned with this resource or this permission
     */
    default Optional<Boolean> check(SessionContext session, String permission, Resource resource) {
        return Optional.empty();
    }

    /** Resource of a check ({@code ResourceRef} of Quadrava's authz.yaml contract). */
    record Resource(String type, String id) {
    }
}

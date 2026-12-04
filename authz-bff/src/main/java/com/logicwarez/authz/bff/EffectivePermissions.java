package com.logicwarez.authz.bff;

import java.util.List;
import java.util.Optional;
import java.util.SortedSet;
import java.util.TreeSet;

import com.logicwarez.authz.session.PermissionContributor;
import com.logicwarez.authz.session.SessionContext;

/**
 * Permissions seen by the UI: those of the session plus those of the application's {@link PermissionContributor}s.
 * Same rule for {@code /authz/capabilities}, {@code /authz/check} and the {@code X-Permissions-Version} header, so
 * the version stays consistent with the list.
 */
public class EffectivePermissions {

    private final List<PermissionContributor> contributors;

    public EffectivePermissions(List<PermissionContributor> contributors) {
        this.contributors = List.copyOf(contributors);
    }

    public SortedSet<String> of(SessionContext session) {
        SortedSet<String> permissions = new TreeSet<>(session.permissions());
        for (PermissionContributor contributor : contributors) {
            permissions.addAll(contributor.permissions(session));
        }
        return permissions;
    }

    public String version(SessionContext session) {
        return contributors.isEmpty() ? session.permissionsVersion()
                : SessionContext.versionOf(of(session), session.currentRole());
    }

    /** Check of a permission, on a resource if given; {@code effective} is the result of {@link #of}. */
    public boolean allows(SessionContext session, SortedSet<String> effective, String permission,
                          PermissionContributor.Resource resource) {
        if (resource != null) {
            for (PermissionContributor contributor : contributors) {
                Optional<Boolean> decision = contributor.check(session, permission, resource);
                if (decision.isPresent()) {
                    return decision.get();
                }
            }
        }
        return effective.contains(permission);
    }
}

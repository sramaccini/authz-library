package com.logicwarez.authz.session;

import java.util.SortedSet;

/** The user has roles on several tenants and none was chosen. */
public class TenantSelectionRequiredException extends RuntimeException {

    private final SortedSet<String> availableTenants;

    public TenantSelectionRequiredException(SortedSet<String> availableTenants) {
        super("Tenant selection required");
        this.availableTenants = availableTenants;
    }

    public SortedSet<String> availableTenants() {
        return availableTenants;
    }
}

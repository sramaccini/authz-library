package com.logicwarez.authz.rbac;

import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * @param flyway    migrations of the RBAC schema, independent of those of the application embedding the library
 * @param schema    PostgreSQL schema of the RBAC tables (created by the migrations); empty: the connection's default
 *                  schema, as up to 2.1. Changing it on an existing database does not move the data.
 * @param directory read-only list of the tenant's users for the UI
 * @param tokens    personal access tokens
 */
@ConfigurationProperties("authz.rbac")
public record RbacProperties(@DefaultValue Flyway flyway, String schema, @DefaultValue Directory directory,
                             @DefaultValue Tokens tokens) {

    /**
     * @param locations  SQL scripts; in development the demo data is added (e.g. classpath:db/authz/seed)
     * @param table      dedicated history table: the versions do not clash with the application's
     * @param outOfOrder allowed only in development, when the seeds have higher versions than the schema
     */
    public record Flyway(@DefaultValue("true") boolean enabled,
                         @DefaultValue("classpath:db/authz/migration") List<String> locations,
                         @DefaultValue("authz_schema_history") String table,
                         @DefaultValue("false") boolean outOfOrder) {
    }

    /**
     * {@code GET /api/v1/directory/users}: active users of the session's tenant, for the UI selectors.
     *
     * @param permission application permission required to read the list; empty: endpoint not exposed (the
     *                   {@code TenantDirectory} service stays available to the application's code)
     */
    public record Directory(String permission) {
    }

    /**
     * Personal access tokens ({@code /api/v1/tokens}), accepted by {@code authz.bff.bearer}.
     *
     * @param enabled    endpoints and token verification; off: existing tokens are not accepted
     * @param maxPerUser active tokens (not revoked, not expired) per user
     * @param maxDays    maximum lifetime of a token, in days
     */
    public record Tokens(@DefaultValue("false") boolean enabled,
                         @DefaultValue("20") int maxPerUser,
                         @DefaultValue("366") int maxDays) {
    }
}

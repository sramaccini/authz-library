package com.logicwarez.authz.rbac.directory;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

import com.logicwarez.authz.rbac.RbacJdbc;

/**
 * Read-only users of a tenant, for selectors, mentions and notifications: active users with at least one role on
 * the tenant, without roles or other tenants. The caller picks the tenant (usually the session's, or that of a job
 * without a session); the {@code GET /api/v1/directory/users} endpoint always uses the session's.
 */
public class TenantDirectory {

    /** Maximum rows per search. */
    public static final int MAX_LIMIT = 200;

    private static final String USERS = """
            SELECT u.username, u.email
              FROM app_user u
             WHERE u.is_active
               AND EXISTS (SELECT 1 FROM user_role ur WHERE ur.user_id = u.id AND ur.tenant_id = :tenant)
            """;

    private final RbacJdbc jdbc;

    public TenantDirectory(RbacJdbc jdbc) {
        this.jdbc = jdbc;
    }

    /** Users whose username or email contains the text (all with an empty text), by username, at most limit. */
    public List<DirectoryUser> search(String tenant, String text, int limit) {
        String needle = text == null ? "" : text.strip().toLowerCase(Locale.ROOT);
        String pattern = "%" + needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
        return jdbc.sql(USERS + """
                           AND (lower(u.username) LIKE :pattern ESCAPE '\\'
                                OR lower(coalesce(u.email, '')) LIKE :pattern ESCAPE '\\')
                         ORDER BY u.username
                         LIMIT :limit
                        """)
                .param("tenant", tenant)
                .param("pattern", pattern)
                .param("limit", Math.clamp(limit, 1, MAX_LIMIT))
                .query(DirectoryUser.class)
                .list();
    }

    /** The user, if active and with at least one role on the tenant. */
    public Optional<DirectoryUser> find(String tenant, String username) {
        return jdbc.sql(USERS + "   AND u.username = :username\n")
                .param("tenant", tenant)
                .param("username", username)
                .query(DirectoryUser.class)
                .optional();
    }

    public record DirectoryUser(String username, String email) {
    }
}

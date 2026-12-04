package com.logicwarez.authz.bff;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedSet;
import java.util.regex.Pattern;

import com.logicwarez.authz.session.PermissionContributor;
import com.logicwarez.authz.session.SessionContext;
import com.fasterxml.jackson.annotation.JsonInclude;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Quadrava's authorization contract (contracts/authz.yaml): the UI uses the permissions only to hide or disable
 * parts of the interface, the real check stays on every API. The permissions are those of the session's tenant,
 * fixed at login or on a tenant switch, plus those of the application's {@link PermissionContributor}s, which
 * also decide the checks with a resource. {@code app} is required by the contract but does not filter
 * (one application per back end). With operational roles the permissions are those of the session's active role: a
 * {@code role} sent by the page (query or body) is ignored, the page cannot widen its own permissions.
 */
@RestController
public class AuthzController {

    static final String VERSION_HEADER = "X-Permissions-Version";
    /** Maximum number of checks in a batch (the contract's maxItems). */
    static final int MAX_CHECKS = 200;
    private static final Pattern PERMISSION = Pattern.compile("^[a-z0-9]+\\.[a-z0-9]+\\.[a-z0-9]+$");

    private final EffectivePermissions permissions;

    public AuthzController(EffectivePermissions permissions) {
        this.permissions = permissions;
    }

    @GetMapping("/authz/capabilities")
    public ResponseEntity<?> capabilities(@RequestParam(required = false) String app,
                                          @AuthenticationPrincipal SessionContext session) {
        if (app == null || app.isBlank()) {
            return BffControllers.problem(HttpStatus.BAD_REQUEST, "Missing app parameter");
        }
        SortedSet<String> effective = permissions.of(session);
        String version = SessionContext.versionOf(effective, session.currentRole());
        return ResponseEntity.ok().header(VERSION_HEADER, version)
                .body(new Capabilities(List.copyOf(effective), version));
    }

    @PostMapping("/authz/check")
    public ResponseEntity<?> check(@RequestBody(required = false) CheckRequest request,
                                   @AuthenticationPrincipal SessionContext session) {
        if (request == null || request.checks() == null) {
            return BffControllers.problem(HttpStatus.BAD_REQUEST, "Missing checks");
        }
        if (request.checks().size() > MAX_CHECKS) {
            return BffControllers.problem(HttpStatus.BAD_REQUEST,
                    "Too many checks in one batch (at most " + MAX_CHECKS + ")");
        }
        for (CheckItem item : request.checks()) {
            if (item == null || item.permission() == null || !PERMISSION.matcher(item.permission()).matches()) {
                return BffControllers.problem(HttpStatus.BAD_REQUEST,
                        "Invalid permission: the format is domain.resource.action, lowercase");
            }
        }
        SortedSet<String> effective = permissions.of(session);
        List<CheckResult> results = request.checks().stream()
                .map(c -> new CheckResult(c.permission(), c.resource(), permissions.allows(session, effective,
                        c.permission(), c.resource() == null ? null
                                : new PermissionContributor.Resource(c.resource().type(), c.resource().id()))))
                .toList();
        return ResponseEntity.ok().header(VERSION_HEADER, SessionContext.versionOf(effective, session.currentRole()))
                .body(new CheckResponse(results));
    }

    /**
     * The user's roles on the session's tenant: the base ones ({@code base: true}, they always apply) and the
     * operational ones, one active at a time. 404 without operational roles, like a service that does not know them:
     * the caller then works with all the permissions.
     */
    @GetMapping("/authz/roles")
    public ResponseEntity<?> roles(@RequestParam(required = false) String app,
                                   @AuthenticationPrincipal SessionContext session) {
        if (app == null || app.isBlank()) {
            return BffControllers.problem(HttpStatus.BAD_REQUEST, "Missing app parameter");
        }
        if (session.operationalRoles().isEmpty()) {
            return BffControllers.problem(HttpStatus.NOT_FOUND, "No operational roles for this user");
        }
        Set<String> operational = new HashSet<>();
        session.operationalRoles().forEach(r -> operational.add(r.id()));
        Map<String, RoleView> roles = new LinkedHashMap<>();
        session.baseRoles().forEach(r -> roles.put(r.id(), new RoleView(r.id(), r.label(), true)));
        // A resolver that does not give the labels of the base roles: the codes apply
        session.roles().stream().filter(r -> !operational.contains(r))
                .forEach(r -> roles.putIfAbsent(r, new RoleView(r, r, true)));
        session.operationalRoles().forEach(r -> roles.put(r.id(), new RoleView(r.id(), r.label(), false)));
        return ResponseEntity.ok(List.copyOf(roles.values()));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<ProblemDetail> unreadable() {
        return BffControllers.problem(HttpStatus.BAD_REQUEST, "Invalid request body");
    }

    public record Capabilities(List<String> permissions, String version) {
    }

    public record ResourceRef(String type, String id) {
    }

    public record CheckItem(String permission, ResourceRef resource) {
    }

    public record CheckRequest(List<CheckItem> checks) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CheckResult(String permission, ResourceRef resource, boolean allowed) {
    }

    public record CheckResponse(List<CheckResult> results) {
    }

    /** A role of {@code GET /authz/roles}: {@code base} always applies, the others are operational. */
    public record RoleView(String id, String label, boolean base) {
    }
}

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
 * Contratto di autorizzazione di Quadrava (contracts/authz.yaml): la UI usa i permessi solo per nascondere o
 * disabilitare parti dell'interfaccia, il controllo vero resta su ogni API. I permessi sono quelli del tenant della
 * sessione, fissati al login o al cambio di tenant, piu' quelli dei {@link PermissionContributor} dell'applicazione,
 * che decidono anche i controlli con una risorsa. {@code app} e' richiesto dal contratto ma non filtra
 * (un'applicazione per back end). Con i ruoli operativi i permessi sono quelli del ruolo attivo della sessione: un
 * {@code role} mandato dalla pagina (query o corpo) e' ignorato, la pagina non puo' allargare i propri permessi.
 */
@RestController
public class AuthzController {

    static final String VERSION_HEADER = "X-Permissions-Version";
    /** Numero massimo di controlli in un batch (maxItems del contratto). */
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
     * Ruoli dell'utente sul tenant della sessione: quelli di base ({@code base: true}, valgono sempre) e quelli
     * operativi, uno attivo alla volta. 404 senza ruoli operativi, come un servizio che non li conosce: il chiamante
     * lavora allora con tutti i permessi.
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
        // Un resolver che non indica le etichette dei ruoli di base: valgono i codici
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

    /** Un ruolo di {@code GET /authz/roles}: {@code base} vale sempre, gli altri sono operativi. */
    public record RoleView(String id, String label, boolean base) {
    }
}

package com.logicwarez.authz.rbac.admin;

import com.logicwarez.authz.rbac.admin.AdminApi.AuditEntry;
import com.logicwarez.authz.rbac.admin.AdminApi.ForgetRequest;
import com.logicwarez.authz.rbac.admin.AdminApi.ForgetResult;
import com.logicwarez.authz.rbac.admin.AdminApi.PermissionView;
import com.logicwarez.authz.rbac.admin.AdminApi.RoleAssignmentRequest;
import com.logicwarez.authz.rbac.admin.AdminApi.RoleCreateRequest;
import com.logicwarez.authz.rbac.admin.AdminApi.RoleUpdateRequest;
import com.logicwarez.authz.rbac.admin.AdminApi.RoleView;
import com.logicwarez.authz.rbac.admin.AdminApi.TenantCreateRequest;
import com.logicwarez.authz.rbac.admin.AdminApi.TenantUserView;
import com.logicwarez.authz.rbac.admin.AdminApi.TenantView;
import com.logicwarez.authz.rbac.admin.AdminApi.UserCreateRequest;
import com.logicwarez.authz.rbac.admin.AdminApi.UserUpdateRequest;
import com.logicwarez.authz.rbac.admin.AdminApi.UserView;
import com.logicwarez.authz.session.SessionContext;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * API di amministrazione RBAC per il frontend (/api/v1/admin/**), autenticata con la sessione di authz-bff.
 * Contratto in docs/authz-admin-openapi-spec.json, generato e verificato dal build (AdminOpenApiTest).
 */
@RestController
@RequestMapping("/api/v1/admin")
@Tag(name = "RBAC administration")
@Validated
public class RbacAdminController {

    private final RbacAdminService service;

    public RbacAdminController(RbacAdminService service) {
        this.service = service;
    }

    @GetMapping("/permissions")
    @Operation(summary = "Permission catalog (read-only)")
    public List<PermissionView> permissions() {
        return service.permissions();
    }

    @GetMapping("/roles")
    @Operation(summary = "Roles with their permissions")
    public List<RoleView> roles() {
        return service.roles();
    }

    @PostMapping("/roles")
    @Operation(summary = "Creates a role (global administrator only)")
    @ResponseStatus(HttpStatus.CREATED)
    public RoleView createRole(@AuthenticationPrincipal SessionContext session,
                               @Valid @RequestBody RoleCreateRequest request) {
        return service.createRole(AdminScope.of(session), request);
    }

    @PutMapping("/roles/{code}")
    @Operation(summary = "Replaces description, permissions and base flag of a non-system role "
            + "(global only, with version)")
    public RoleView updateRole(@AuthenticationPrincipal SessionContext session,
                               @PathVariable @Pattern(regexp = AdminApi.ROLE_CODE) String code,
                               @Valid @RequestBody RoleUpdateRequest request) {
        return service.updateRole(AdminScope.of(session), code, request);
    }

    @DeleteMapping("/roles/{code}")
    @Operation(summary = "Deletes an unassigned, non-system role (global only)")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteRole(@AuthenticationPrincipal SessionContext session,
                           @PathVariable @Pattern(regexp = AdminApi.ROLE_CODE) String code) {
        service.deleteRole(AdminScope.of(session), code);
    }

    @GetMapping("/tenants")
    @Operation(summary = "Tenants the administrator can manage")
    public List<TenantView> tenants(@AuthenticationPrincipal SessionContext session) {
        return service.tenants(AdminScope.of(session));
    }

    @PostMapping("/tenants")
    @Operation(summary = "Creates a tenant (global administrator only)")
    @ResponseStatus(HttpStatus.CREATED)
    public TenantView createTenant(@AuthenticationPrincipal SessionContext session,
                                   @Valid @RequestBody TenantCreateRequest request) {
        return service.createTenant(AdminScope.of(session), request);
    }

    @GetMapping("/tenants/{tenant}/users")
    @Operation(summary = "Users with at least one role on the tenant, sorted by username")
    public List<TenantUserView> tenantUsers(@AuthenticationPrincipal SessionContext session,
                                            @PathVariable @Pattern(regexp = AdminApi.TENANT_CODE) String tenant,
                                            @RequestParam(defaultValue = "50") int limit,
                                            @RequestParam(defaultValue = "0") int offset) {
        return service.tenantUsers(AdminScope.of(session), tenant, limit, offset);
    }

    @PutMapping("/tenants/{tenant}/users/{username}/roles")
    @Operation(summary = "Replaces the user's roles on the tenant (empty list = no roles)")
    public UserView replaceUserRoles(@AuthenticationPrincipal SessionContext session,
                                     @PathVariable @Pattern(regexp = AdminApi.TENANT_CODE) String tenant,
                                     @PathVariable @Pattern(regexp = AdminApi.USERNAME) String username,
                                     @Valid @RequestBody RoleAssignmentRequest request) {
        return service.replaceUserRoles(AdminScope.of(session), tenant, username, request);
    }

    @PostMapping("/tenants/{tenant}/users/{username}/forget")
    @Operation(summary = "Pseudonymizes the user in the tenant's audit log (no roles left on the tenant); "
            + "deletes the user if no roles are left")
    public ForgetResult forgetUser(@AuthenticationPrincipal SessionContext session,
                                   @PathVariable @Pattern(regexp = AdminApi.TENANT_CODE) String tenant,
                                   @PathVariable @Pattern(regexp = AdminApi.USERNAME) String username,
                                   @Valid @RequestBody ForgetRequest request) {
        return service.forgetUser(AdminScope.of(session), tenant, username, request.pseudonym());
    }

    @GetMapping("/users/{username}")
    @Operation(summary = "User with the assignments visible to the administrator")
    public UserView user(@AuthenticationPrincipal SessionContext session,
                         @PathVariable @Pattern(regexp = AdminApi.USERNAME) String username) {
        return service.user(AdminScope.of(session), username);
    }

    @PostMapping("/users")
    @Operation(summary = "Registers a user that already exists in the IAM")
    @ResponseStatus(HttpStatus.CREATED)
    public UserView createUser(@AuthenticationPrincipal SessionContext session,
                               @Valid @RequestBody UserCreateRequest request) {
        return service.createUser(AdminScope.of(session), request);
    }

    @PatchMapping("/users/{username}")
    @Operation(summary = "Activates/deactivates or changes the email (global only, not on oneself)")
    public UserView updateUser(@AuthenticationPrincipal SessionContext session,
                               @PathVariable @Pattern(regexp = AdminApi.USERNAME) String username,
                               @Valid @RequestBody UserUpdateRequest request) {
        return service.updateUser(AdminScope.of(session), username, request);
    }

    @GetMapping("/audit")
    @Operation(summary = "Change log, most recent first (a delegate sees only their own tenant)")
    public List<AuditEntry> audit(@AuthenticationPrincipal SessionContext session,
                                  @RequestParam(required = false) @Pattern(regexp = AdminApi.TENANT_CODE) String tenant,
                                  @RequestParam(defaultValue = "50") int limit,
                                  @RequestParam(defaultValue = "0") int offset) {
        return service.audit(AdminScope.of(session), tenant, limit, offset);
    }
}

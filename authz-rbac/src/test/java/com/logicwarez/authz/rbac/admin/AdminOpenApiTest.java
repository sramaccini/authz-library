package com.logicwarez.authz.rbac.admin;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import com.logicwarez.authz.rbac.RbacAutoConfiguration;
import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import io.swagger.v3.oas.models.servers.Server;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.session.MapSessionRepository;
import org.springframework.session.config.annotation.web.http.EnableSpringHttpSession;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Generates the OpenAPI definition of /api/v1/admin/** with springdoc and compares it with
 * docs/authz-admin-openapi-spec.json: if the controller changes and the definition does not, the build fails.
 * To update it: {@code mvn -pl authz-rbac -am test -Dtest=AdminOpenApiTest -Dsurefire.failIfNoSpecifiedTests=false
 * -Dopenapi.update=true}. The generated copy is always left in target/authz-admin-openapi-spec.json.
 */
@SpringBootTest(classes = AdminOpenApiTest.TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"springdoc.writer-with-order-by-keys=true", "springdoc.paths-to-match=/api/v1/admin/**"})
class AdminOpenApiTest {

    static final Path SPEC = Path.of("..", "docs", "authz-admin-openapi-spec.json");

    private static final JsonMapper JSON = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build();

    @LocalServerPort
    int port;

    @Test
    void definitionUpToDate() throws Exception {
        HttpResponse<String> response = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/v3/api-docs")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(200);
        // Indentation uses the system line separator: LF everywhere, to get the same file on Windows and in CI
        String generated = JSON.writeValueAsString(JSON.readTree(response.body())).replace("\r\n", "\n") + "\n";

        Files.writeString(Path.of("target", SPEC.getFileName().toString()), generated, StandardCharsets.UTF_8);
        if (Boolean.getBoolean("openapi.update")) {
            Files.writeString(SPEC, generated, StandardCharsets.UTF_8);
            return;
        }
        assertThat(Files.readString(SPEC, StandardCharsets.UTF_8).replace("\r\n", "\n"))
                .as("%s does not match the controller: regenerate it with -Dopenapi.update=true (see javadoc)", SPEC)
                .isEqualTo(generated);
    }

    /** Only the controller and the error handling, with a mock service: no database, no scanning. */
    @SpringBootConfiguration
    @EnableAutoConfiguration(exclude = {DataSourceAutoConfiguration.class, RbacAutoConfiguration.class})
    @EnableSpringHttpSession
    @Import({RbacAdminController.class, RbacAdminExceptionHandler.class})
    static class TestApp {

        @Bean
        RbacAdminService rbacAdminService() {
            return Mockito.mock(RbacAdminService.class);
        }

        @Bean
        MapSessionRepository sessionRepository() {
            return new MapSessionRepository(new java.util.concurrent.ConcurrentHashMap<>());
        }

        @Bean
        SecurityFilterChain security(HttpSecurity http) {
            http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
            return http.build();
        }

        @Bean
        OpenAPI adminOpenApi() {
            return new OpenAPI()
                    .info(new Info().title("ms-authz - RBAC administration API").version("v1").description(DESCRIPTION))
                    .servers(List.of(new Server().url("http://localhost:8080").description("Application with authz-bff")))
                    .components(new Components().addSecuritySchemes("sessionCookie",
                            new SecurityScheme().type(SecurityScheme.Type.APIKEY).in(SecurityScheme.In.COOKIE)
                                    .name("SESSION_ID")))
                    .addSecurityItem(new SecurityRequirement().addList("sessionCookie"));
        }

        private static final String DESCRIPTION = """
                APIs for the SPA administration interface, exposed by the application that embeds authz-bff and \
                authz-rbac (same origin as the SPA).

                **Authentication**: session cookie set by the BFF at login (`SESSION_ID` in the example \
                application; no token in JavaScript). `POST`, `PUT`, `PATCH`, `DELETE` requests must carry the \
                `X-XSRF-TOKEN` header with the value of the `XSRF-TOKEN` cookie; an `Origin` header, if present, \
                must be an allowed origin.

                **Scopes**
                - `authz.rbac.manage` (role `TENANT_ADMIN`): delegated administrator, only the tenant of their own \
                session.
                - `authz.rbac.manageglobal` (role `GLOBAL_ADMIN`): every tenant; exclusively defines roles, creates \
                tenants, activates and deactivates users.

                **Rules**
                - The permission catalog and the system roles (`system: true`) change only through migrations.
                - Permissions whose action ends in `global` exist only in `GLOBAL_ADMIN`; a delegated administrator \
                neither assigns nor removes roles that contain them.
                - Nobody can change their own assignments or deactivate themselves.
                - Changes take effect at the next login of the users involved; for an immediate effect, revoke the \
                sessions with `DELETE /bff/admin/users/{username}/sessions` (an authz-bff endpoint).
                - Every change is recorded in the audit log.

                **Errors**: `application/problem+json` (RFC 9457), `type` = `urn:problem:auth-service:<code>`: \
                `tenant-out-of-scope`, `global-admin-required`, `global-role`, `self-modification`, `system-role`, \
                `access-denied` (403); `unknown-role`, `unknown-permission`, `global-permission`, \
                `invalid-pseudonym` (400); `not-found` (404); `version-mismatch`, `role-exists`, `role-assigned`, \
                `tenant-exists`, `user-exists`, `pseudonym-exists`, `user-has-roles` (409).
                """;
    }
}

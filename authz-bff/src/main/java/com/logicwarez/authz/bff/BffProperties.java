package com.logicwarez.authz.bff;

import java.net.URI;
import java.time.Duration;
import java.util.List;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * Configuration of the embedded BFF. Cookie, inactivity timeout and Redis are the standard properties
 * of Spring Boot and Spring Session (server.servlet.session.*, spring.session.*, spring.data.redis.*).
 */
@Validated
@ConfigurationProperties("authz.bff")
public record BffProperties(@Valid @DefaultValue Oidc oidc,
                            @Valid @DefaultValue Session session,
                            @Valid @NotNull Frontend frontend,
                            @Valid @DefaultValue LoginRateLimit loginRateLimit,
                            @Valid @DefaultValue Bearer bearer,
                            @Valid @DefaultValue BackchannelLogout backchannelLogout,
                            @Valid @DefaultValue RecentLogin recentLogin,
                            @Valid @DefaultValue SessionRateLimit sessionRateLimit,
                            @Valid @DefaultValue TokenRelay tokenRelay) {

    /**
     * Token relay: the login leaves the IAM's access and refresh tokens in the session, to forward them to separate
     * services with {@link SessionAccessTokens}. Off: the tokens are deleted right after the login.
     *
     * @param clockSkew how early an expiring access token is renewed
     */
    public record TokenRelay(@DefaultValue("false") boolean enabled,
                             @DefaultValue("60s") @NotNull Duration clockSkew) {
    }

    /**
     * Recent login before sensitive actions: on the given paths a session authenticated on the IAM more than
     * {@code maxAge} ago gets {@code 401} (Problem {@code urn:problem:authz:recent-login-required}). Off with
     * empty {@code paths}.
     *
     * @param paths paths, optionally preceded by the method: {@code /api/admin/**}, {@code POST /api/me/tokens}
     */
    public record RecentLogin(@DefaultValue("15m") @NotNull Duration maxAge,
                              @DefaultValue List<String> paths) {
    }

    /** Per-user limit on the requests of browser sessions, with a counter shared on Redis. */
    public record SessionRateLimit(@DefaultValue("false") boolean enabled,
                                   @DefaultValue("/api/**") List<String> paths,
                                   @DefaultValue("600") @Positive int maxRequests,
                                   @DefaultValue("1m") @NotNull Duration window,
                                   @DefaultValue("authz:ratelimit:session:") @NotBlank String redisKeyPrefix) {
    }

    /**
     * OIDC Back-Channel Logout: the IAM calls {@code POST /bff/backchannel-logout} and the BFF closes the linked
     * sessions. Requires Redis with {@code spring.session.data.redis.repository-type=indexed}.
     *
     * @param redisKeyPrefix prefix of the keys linking the IAM's {@code sid}/{@code sub} to the user
     */
    public record BackchannelLogout(@DefaultValue("false") boolean enabled,
                                    @DefaultValue("authz:oidc:") @NotBlank String redisKeyPrefix) {
    }

    /** @param nameClaim claim with the full name to display (name field of /bff/user) */
    public record Oidc(@DefaultValue("iam") @NotBlank String registrationId,
                       @DefaultValue("preferred_username") @NotBlank String usernameClaim,
                       @DefaultValue("name") @NotBlank String nameClaim) {
    }

    /**
     * @param loginSuccessUrl home of the applications: login destination without a return page
     * @param allowedOrigins  origins of the applications: login return pages and allowed Origin headers
     *                        (the BFF's public origin is always allowed)
     */

    /** @param absoluteTimeout maximum lifetime of a session even if the user stays active */
    public record Session(@DefaultValue("10h") @NotNull Duration absoluteTimeout) {
    }

    public record Frontend(@NotNull URI loginSuccessUrl,
                           @NotNull URI loginFailureUrl,
                           @NotNull URI postLogoutUrl,
                           @DefaultValue List<String> allowedOrigins) {
    }

    /** Per-IP limit on the OIDC login entry points, with a counter shared on Redis. */
    public record LoginRateLimit(@DefaultValue("true") boolean enabled,
                                 @DefaultValue("20") @Positive int maxRequests,
                                 @DefaultValue("1m") @NotNull Duration window,
                                 @DefaultValue("authz:ratelimit:login:") @NotBlank String redisKeyPrefix) {
    }

    /**
     * Access with a token ({@code Authorization: Bearer}) for tools and integrations that do not keep a session:
     * an IAM access token (user or service account) or a personal access token ({@code pat_...}).
     *
     * @param paths          paths where the token is accepted (elsewhere the header is ignored)
     * @param issuerUri      issuer of the tokens; empty: that of the login's OIDC provider
     * @param allowedClients clients ({@code azp}) whose tokens are accepted; empty: all clients of the issuer
     * @param tenantHeader   header with the request's tenant; without it, the user's last used tenant
     */
    public record Bearer(@DefaultValue("false") boolean enabled,
                         @DefaultValue("/api/**") List<String> paths,
                         URI issuerUri,
                         @DefaultValue List<String> allowedClients,
                         @DefaultValue("X-Tenant") @NotBlank String tenantHeader,
                         @Valid @DefaultValue RateLimit rateLimit) {
    }

    /** Per-user (or service account) limit on requests with a token, with a counter shared on Redis. */
    public record RateLimit(@DefaultValue("true") boolean enabled,
                            @DefaultValue("600") @Positive int maxRequests,
                            @DefaultValue("1m") @NotNull Duration window,
                            @DefaultValue("authz:ratelimit:bearer:") @NotBlank String redisKeyPrefix) {
    }
}

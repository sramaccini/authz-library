package com.logicwarez.authz.bff;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.stream.Collectors;

import com.logicwarez.authz.session.AuthorizationResolver;
import com.logicwarez.authz.session.PersonalAccessTokenVerifier;
import com.logicwarez.authz.session.SessionContext;
import com.logicwarez.authz.session.SessionContextConfigurer;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationContext;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * BFF embedded in the application:
 * <pre>
 * http.with(BffConfigurer.bff(), Customizer.withDefaults())
 *     .authorizeHttpRequests(auth -> auth
 *         .requestMatchers(BffControllers.PUBLIC_PATHS).permitAll()
 *         .anyRequest().authenticated());
 * </pre>
 * OIDC login, SessionContext in Spring Session, 401 on calls without a session (never a redirect), CSRF for
 * single-page applications (XSRF-TOKEN cookie readable by the page, X-XSRF-TOKEN header on writes),
 * Origin check, X-Permissions-Version header, X-Active-Role with the session's operational role and a rate
 * limit on login: the rules of Quadrava's contracts/bff.yaml.
 */
public class BffConfigurer extends AbstractHttpConfigurer<BffConfigurer, HttpSecurity> {

    public static BffConfigurer bff() {
        return new BffConfigurer();
    }

    @Override
    public void init(HttpSecurity http) {
        ApplicationContext context = http.getSharedObject(ApplicationContext.class);
        http.with(SessionContextConfigurer.sessionContext(), Customizer.withDefaults());
        // token relay: the login's authorized client goes into the session (Redis) and ends with it
        SessionAccessTokens relay = context.getBeanProvider(SessionAccessTokens.class).getIfAvailable();
        if (relay != null) {
            http.oauth2Login(login -> login.authorizedClientRepository(relay.repository()));
        }
        http.oauth2Login(login -> login
                .authorizationEndpoint(endpoint -> endpoint.authorizationRequestResolver(
                        new SessionGuards.MaxAgeAuthorizationRequestResolver(
                                context.getBean(ClientRegistrationRepository.class))))
                .successHandler(context.getBean(LoginSupport.LoginSuccessHandler.class))
                .failureHandler(context.getBean(LoginSupport.LoginFailureHandler.class)));
        // API for a SPA: never a redirect to the login page, always 401
        http.exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)));
        // spa(): token read from the X-XSRF-TOKEN header; the XSRF-TOKEN cookie is not HttpOnly: the page reads it
        // Requests authenticated with a token (BearerTokenFilter) carry no implicit credentials: no CSRF
        http.csrf(csrf -> csrf.spa().csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                .ignoringRequestMatchers(request -> request.getAttribute(BearerTokenFilter.ATTRIBUTE) != null)
                // called by the IAM, server to server, authenticated by the logout token's signature
                .ignoringRequestMatchers(PathPatternRequestMatcher.withDefaults()
                        .matcher(HttpMethod.POST, BackChannelLogout.PATH)));
        // POST /logout belongs to BffControllers (JSON response with the logout address on the IAM)
        http.logout(logout -> logout.disable());
    }

    @Override
    public void configure(HttpSecurity http) {
        ApplicationContext context = http.getSharedObject(ApplicationContext.class);
        BffProperties properties = context.getBean(BffProperties.class);
        http.addFilterAfter(new OriginCheckFilter(context.getBean(LoginSupport.OriginPolicy.class)),
                SecurityContextHolderFilter.class);
        http.addFilterAfter(new ActiveRoleFilter(), SecurityContextHolderFilter.class);
        http.addFilterAfter(new CsrfCookieFilter(), CsrfFilter.class);
        http.addFilterAfter(new PermissionsVersionFilter(context.getBean(EffectivePermissions.class)), CsrfFilter.class);
        if (properties.sessionRateLimit().enabled()) {
            http.addFilterAfter(new SessionGuards.SessionRateLimitFilter(properties.sessionRateLimit(),
                    context.getBeanProvider(StringRedisTemplate.class).getIfAvailable()), CsrfFilter.class);
        }
        if (!properties.recentLogin().paths().isEmpty()) {
            http.addFilterAfter(new SessionGuards.RecentLoginFilter(properties.recentLogin(), Clock.systemUTC()),
                    CsrfFilter.class);
        }
        if (properties.bearer().enabled()) {
            http.addFilterBefore(new BearerTokenFilter(properties,
                    () -> context.containsBean(BffAutoConfiguration.BEARER_DECODER)
                            ? context.getBean(BffAutoConfiguration.BEARER_DECODER, JwtDecoder.class) : null,
                    context.getBeanProvider(PersonalAccessTokenVerifier.class),
                    context.getBean(AuthorizationResolver.class),
                    context.getBeanProvider(StringRedisTemplate.class).getIfAvailable(), Clock.systemUTC()),
                    OriginCheckFilter.class);
        }
        if (properties.loginRateLimit().enabled()) {
            http.addFilterBefore(new LoginRateLimitFilter(context.getBeanProvider(StringRedisTemplate.class)
                    .getIfAvailable(), properties.loginRateLimit()), OAuth2AuthorizationRequestRedirectFilter.class);
        }
    }

    static void problem(HttpServletResponse response, HttpStatus status, String detail) throws IOException {
        problem(response, status, "about:blank", detail, null);
    }

    /** Problem with its own type; title is the detail, extra are already formatted JSON fields (or null). */
    static void problem(HttpServletResponse response, HttpStatus status, String type, String detail, String extra)
            throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8);
        String title = "about:blank".equals(type) ? status.getReasonPhrase() : detail;
        response.getWriter().write("{\"type\":\"" + type + "\",\"title\":\"" + title
                + "\",\"status\":" + status.value() + ",\"detail\":\"" + detail + "\""
                + (extra == null ? "" : "," + extra) + "}");
    }

    static final class OriginCheckFilter extends OncePerRequestFilter {

        private final LoginSupport.OriginPolicy policy;

        OriginCheckFilter(LoginSupport.OriginPolicy policy) {
            this.policy = policy;
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            if (request.getAttribute(BearerTokenFilter.ATTRIBUTE) == null && !policy.isAllowed(request)) {
                problem(response, HttpStatus.FORBIDDEN, "Origin not allowed");
                return;
            }
            chain.doFilter(request, response);
        }
    }

    /**
     * Reads the CSRF token on every request, so the XSRF-TOKEN cookie reaches the browser with the first response
     * (Spring Security creates it only when someone reads it).
     */
    static final class CsrfCookieFilter extends OncePerRequestFilter {

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            if (request.getAttribute(CsrfToken.class.getName()) instanceof CsrfToken token) {
                token.getToken();
            }
            chain.doFilter(request, response);
        }
    }

    /**
     * {@code X-Active-Role} header (Quadrava's ADR-28): for the application, and for the services it forwards
     * requests to, it is the session's active operational role, never the one sent by the page; missing without an
     * operational role and for requests with a token, which have the permissions of all roles.
     */
    static final class ActiveRoleFilter extends OncePerRequestFilter {

        static final String HEADER = "X-Active-Role";

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            chain.doFilter(new HttpServletRequestWrapper(request) {
                // read when needed: the token filter, which marks the request, may come after this one
                private String role() {
                    return request.getAttribute(BearerTokenFilter.ATTRIBUTE) != null ? null
                            : SessionContext.from(request).map(SessionContext::currentRole).orElse(null);
                }

                @Override
                public String getHeader(String name) {
                    return HEADER.equalsIgnoreCase(name) ? role() : super.getHeader(name);
                }

                @Override
                public Enumeration<String> getHeaders(String name) {
                    if (!HEADER.equalsIgnoreCase(name)) {
                        return super.getHeaders(name);
                    }
                    String role = role();
                    return Collections.enumeration(role == null ? List.of() : List.of(role));
                }

                @Override
                public Enumeration<String> getHeaderNames() {
                    List<String> names = Collections.list(super.getHeaderNames()).stream()
                            .filter(n -> !HEADER.equalsIgnoreCase(n)).collect(Collectors.toCollection(ArrayList::new));
                    if (role() != null) {
                        names.add(HEADER);
                    }
                    return Collections.enumeration(names);
                }
            }, response);
        }
    }

    /** The session's permissions version on every response: when it changes, the UI reloads the permissions. */
    static final class PermissionsVersionFilter extends OncePerRequestFilter {

        private final EffectivePermissions permissions;

        PermissionsVersionFilter(EffectivePermissions permissions) {
            this.permissions = permissions;
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
            if (authentication != null && authentication.getPrincipal() instanceof SessionContext session) {
                response.setHeader(AuthzController.VERSION_HEADER, permissions.version(session));
            }
            chain.doFilter(request, response);
        }
    }

    /** Per-IP limit on the login entry points; counter on Redis shared between instances, fail-open. */
    static final class LoginRateLimitFilter extends OncePerRequestFilter {

        private static final Logger log = LoggerFactory.getLogger(LoginRateLimitFilter.class);

        private final StringRedisTemplate redis;
        private final BffProperties.LoginRateLimit limit;

        LoginRateLimitFilter(StringRedisTemplate redis, BffProperties.LoginRateLimit limit) {
            this.redis = redis;
            this.limit = limit;
        }

        @Override
        protected boolean shouldNotFilter(HttpServletRequest request) {
            String path = request.getRequestURI().substring(request.getContextPath().length());
            return redis == null || !(path.equals("/bff/login") || path.startsWith("/oauth2/authorization/")
                    || path.startsWith("/login/oauth2/code/"));
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String key = limit.redisKeyPrefix() + request.getRemoteAddr();
            try {
                Long count = redis.opsForValue().increment(key);
                if (count != null && count == 1) {
                    redis.expire(key, limit.window());
                }
                if (count != null && count > limit.maxRequests()) {
                    response.setHeader("Retry-After", String.valueOf(Math.max(1, limit.window().toSeconds())));
                    problem(response, HttpStatus.TOO_MANY_REQUESTS, "Too many login attempts");
                    return;
                }
            } catch (DataAccessException e) {
                log.warn("Login rate limiting unavailable: {}", e.toString());
            }
            chain.doFilter(request, response);
        }
    }
}

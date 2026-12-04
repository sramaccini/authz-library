package com.logicwarez.authz.bff;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import com.logicwarez.authz.session.AuthorizationResolver;
import com.logicwarez.authz.session.SessionContext;
import com.logicwarez.authz.session.TenantSelectionRequiredException;
import com.logicwarez.authz.session.UserNotAuthorizedException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.web.util.UriComponentsBuilder;

/** Components of OIDC login and logout: redirects, outcome handlers, logout URL on the IAM, Origin check. */
public final class LoginSupport {

    /** Session attributes reserved to the BFF. */
    static final String TENANT_HINT = "authz.bff.tenant";
    static final String RETURN_TO = "authz.bff.return";
    static final String ID_TOKEN = "authz.bff.id_token";

    private LoginSupport() {
    }

    /** Codes returned to the frontend as ?error= on the login error page. */
    public enum LoginErrorCode {
        ACCESS_DENIED("access_denied"),
        TENANT_SELECTION_REQUIRED("tenant_selection_required"),
        AUTH_SERVICE_UNAVAILABLE("auth_service_unavailable"),
        LOGIN_FAILED("login_failed");

        private final String code;

        LoginErrorCode(String code) {
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    /**
     * Origins of the applications served by the BFF: the configured ones (authz.bff.frontend.allowed-origins) plus
     * the public origin of the BFF itself, for pages served on the same address (for example by Quadrava's runtime
     * image). Behind a proxy the public origin requires server.forward-headers-strategy=framework.
     */
    public static class Origins {

        private final Set<String> allowed;

        public Origins(BffProperties properties) {
            this.allowed = properties.frontend().allowedOrigins().stream()
                    .map(o -> o.replaceAll("/+$", "").toLowerCase(Locale.ROOT))
                    .collect(Collectors.toUnmodifiableSet());
        }

        public boolean isApplication(String origin, HttpServletRequest request) {
            if (origin == null) {
                return false;
            }
            String normalized = origin.toLowerCase(Locale.ROOT);
            return allowed.contains(normalized) || normalized.equals(own(request));
        }

        /** The address, if it is an absolute http(s) URL without credentials in one of the applications' origins. */
        public Optional<String> applicationUrl(String url, HttpServletRequest request) {
            try {
                URI uri = new URI(url);
                String scheme = uri.getScheme() == null ? null : uri.getScheme().toLowerCase(Locale.ROOT);
                if (!("http".equals(scheme) || "https".equals(scheme)) || uri.getHost() == null
                        || uri.getRawUserInfo() != null) {
                    return Optional.empty();
                }
                return isApplication(origin(scheme, uri.getHost(), uri.getPort()), request)
                        ? Optional.of(uri.toString()) : Optional.empty();
            } catch (URISyntaxException e) {
                return Optional.empty();
            }
        }

        private static String own(HttpServletRequest request) {
            return origin(request.getScheme(), request.getServerName(), request.getServerPort());
        }

        private static String origin(String scheme, String host, int port) {
            boolean defaultPort = port == -1 || ("http".equalsIgnoreCase(scheme) && port == 80)
                    || ("https".equalsIgnoreCase(scheme) && port == 443);
            return (scheme + "://" + host + (defaultPort ? "" : ":" + port)).toLowerCase(Locale.ROOT);
        }
    }

    /** Redirect to the already verified return page or to fixed frontend URLs (no open redirect). */
    public static class LoginRedirects {

        private final BffProperties.Frontend frontend;

        public LoginRedirects(BffProperties properties) {
            this.frontend = properties.frontend();
        }

        void toSuccess(HttpServletResponse response, String returnTo) throws IOException {
            response.sendRedirect(returnTo != null ? returnTo : frontend.loginSuccessUrl().toString());
        }

        void toFailure(HttpServletResponse response, LoginErrorCode error) throws IOException {
            response.sendRedirect(UriComponentsBuilder.fromUri(frontend.loginFailureUrl())
                    .queryParam("error", error.code()).build(true).toUriString());
        }
    }

    /**
     * After the OIDC login: resolves roles and permissions in-process, saves the {@link SessionContext} in the session
     * (already regenerated by Spring Security against session fixation), indexes the session by username
     * (revocation), keeps only the ID token for the logout on the IAM and goes back to the page given to /bff/login.
     * Access and refresh tokens are deleted, except with authz.bff.token-relay (they stay in the session).
     */
    public static class LoginSuccessHandler implements AuthenticationSuccessHandler {

        private static final Logger log = LoggerFactory.getLogger(LoginSuccessHandler.class);

        private final AuthorizationResolver resolver;
        private final ObjectProvider<OAuth2AuthorizedClientRepository> authorizedClients;
        private final LoginRedirects redirects;
        private final BffProperties properties;
        private final Clock clock;
        private final BackChannelLogout.SessionIndex sessionIndex;

        public LoginSuccessHandler(AuthorizationResolver resolver,
                                   ObjectProvider<OAuth2AuthorizedClientRepository> authorizedClients,
                                   LoginRedirects redirects, BffProperties properties, Clock clock) {
            this(resolver, authorizedClients, redirects, properties, clock, null);
        }

        /** @param sessionIndex index for the back-channel logout; null if not enabled */
        public LoginSuccessHandler(AuthorizationResolver resolver,
                                   ObjectProvider<OAuth2AuthorizedClientRepository> authorizedClients,
                                   LoginRedirects redirects, BffProperties properties, Clock clock,
                                   BackChannelLogout.SessionIndex sessionIndex) {
            this.resolver = resolver;
            this.authorizedClients = authorizedClients;
            this.redirects = redirects;
            this.properties = properties;
            this.clock = clock;
            this.sessionIndex = sessionIndex;
        }

        @Override
        public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                            Authentication authentication) throws IOException {
            HttpSession session = request.getSession();
            Object tenant = session.getAttribute(TENANT_HINT);
            Object returnTo = session.getAttribute(RETURN_TO);
            session.removeAttribute(TENANT_HINT);
            session.removeAttribute(RETURN_TO);
            session.removeAttribute(SessionGuards.MAX_AGE);
            if (!(authentication instanceof OAuth2AuthenticationToken oauth)) {
                fail(request, response, LoginErrorCode.LOGIN_FAILED);
                return;
            }
            if (!properties.tokenRelay().enabled()) {
                removeAuthorizedClient(oauth, request, response);
            }
            String username = oauth.getPrincipal().getAttribute(properties.oidc().usernameClaim());
            if (username == null || username.isBlank()) {
                log.warn("Claim '{}' missing in the IAM token", properties.oidc().usernameClaim());
                fail(request, response, LoginErrorCode.LOGIN_FAILED);
                return;
            }
            AuthorizationResolver.Resolved resolved;
            try {
                resolved = resolver.resolve(username, tenant instanceof String t ? t : null);
            } catch (UserNotAuthorizedException e) {
                log.info("User {} not enabled", username);
                fail(request, response, LoginErrorCode.ACCESS_DENIED);
                return;
            } catch (TenantSelectionRequiredException e) {
                fail(request, response, LoginErrorCode.TENANT_SELECTION_REQUIRED);
                return;
            } catch (RuntimeException e) {
                log.error("Permission resolution failed for {}: {}", username, e.toString());
                fail(request, response, LoginErrorCode.AUTH_SERVICE_UNAVAILABLE);
                return;
            }
            Instant now = clock.instant();
            String name = oauth.getPrincipal().getAttribute(properties.oidc().nameClaim());
            // the resolver's email; if it does not know it (resolver with only the username), the standard OIDC claim
            String email = resolved.email() != null ? resolved.email() : oauth.getPrincipal().getAttribute("email");
            session.setAttribute(SessionContext.ATTRIBUTE, new SessionContext(resolved.username(), name,
                    email, resolved.tenantId(), resolved.tenants(), resolved.roles(),
                    resolved.permissions(), now, now.plus(properties.session().absoluteTimeout()),
                    resolved.operationalRoles(), resolved.currentRole(),
                    resolved.baseRoles()));
            session.setAttribute(FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME, resolved.username());
            // for the list of the user's sessions: where from and with what they connected
            session.setAttribute(UserSessions.CLIENT_IP, request.getRemoteAddr());
            String agent = request.getHeader("User-Agent");
            if (agent != null) {
                session.setAttribute(UserSessions.USER_AGENT,
                        agent.length() > UserSessions.USER_AGENT_MAX ? agent.substring(0, UserSessions.USER_AGENT_MAX) : agent);
            }
            // time of the IAM authentication (auth_time claim), for authz.bff.recent-login; without it: the login
            Instant authTime = oauth.getPrincipal() instanceof OidcUser user && user.getIdToken().getAuthenticatedAt() != null
                    ? user.getIdToken().getAuthenticatedAt() : now;
            session.setAttribute(SessionGuards.AUTH_TIME, authTime.isAfter(now) ? now : authTime);
            if (oauth.getPrincipal() instanceof OidcUser oidc) {
                session.setAttribute(ID_TOKEN, oidc.getIdToken().getTokenValue());
                String sid = oidc.getIdToken().getClaimAsString("sid");
                if (sid != null) {
                    session.setAttribute(UserSessions.OIDC_SID, sid);
                }
                session.setAttribute(UserSessions.OIDC_SUB, oidc.getSubject());
                if (sessionIndex != null) {
                    try {
                        sessionIndex.remember(sid, oidc.getSubject(), resolved.username());
                    } catch (RuntimeException e) {
                        log.warn("Back-channel logout index not updated for {}: {}", resolved.username(), e.toString());
                    }
                }
            }
            log.info("Session created for user={} tenant={}", resolved.username(), resolved.tenantId());
            redirects.toSuccess(response, returnTo instanceof String url ? url : null);
        }

        private void removeAuthorizedClient(OAuth2AuthenticationToken oauth, HttpServletRequest request,
                                            HttpServletResponse response) {
            OAuth2AuthorizedClientRepository repository = authorizedClients.getIfAvailable();
            if (repository != null) {
                repository.removeAuthorizedClient(oauth.getAuthorizedClientRegistrationId(), oauth, request, response);
            }
        }

        private void fail(HttpServletRequest request, HttpServletResponse response, LoginErrorCode code)
                throws IOException {
            HttpSession session = request.getSession(false);
            if (session != null) {
                session.invalidate();
            }
            redirects.toFailure(response, code);
        }
    }

    /** OIDC login failed before reaching the outcome (IAM error, invalid state...). */
    public static class LoginFailureHandler implements AuthenticationFailureHandler {

        private final LoginRedirects redirects;

        public LoginFailureHandler(LoginRedirects redirects) {
            this.redirects = redirects;
        }

        @Override
        public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                            AuthenticationException exception) throws IOException {
            redirects.toFailure(response, LoginErrorCode.LOGIN_FAILED);
        }
    }

    /**
     * Logout URL on the IAM (OIDC RP-Initiated Logout): end_session_endpoint with id_token_hint, client_id and
     * post_logout_redirect_uri. Without an endpoint published by the IAM it goes straight back to the frontend.
     */
    public static class IamLogout {

        private final ClientRegistrationRepository registrations;
        private final String registrationId;
        private final String postLogoutUrl;

        public IamLogout(ClientRegistrationRepository registrations, BffProperties properties) {
            this.registrations = registrations;
            this.registrationId = properties.oidc().registrationId();
            this.postLogoutUrl = properties.frontend().postLogoutUrl().toString();
        }

        public String logoutUrl(String idToken) {
            ClientRegistration registration = registrations.findByRegistrationId(registrationId);
            Object endpoint = registration == null ? null
                    : registration.getProviderDetails().getConfigurationMetadata().get("end_session_endpoint");
            if (endpoint == null) {
                return postLogoutUrl;
            }
            UriComponentsBuilder url = UriComponentsBuilder.fromUriString(endpoint.toString())
                    .queryParam("client_id", registration.getClientId())
                    .queryParam("post_logout_redirect_uri", postLogoutUrl);
            if (idToken != null) {
                url.queryParam("id_token_hint", idToken);
            }
            return url.encode().build().toUriString();
        }
    }

    /**
     * Defense in depth next to the CSRF token: a non-idempotent request with an Origin header foreign
     * to the applications is rejected. Without Origin (non-browser client) the CSRF token alone decides.
     */
    public static class OriginPolicy {

        private static final Set<String> SAFE_METHODS =
                Set.of(HttpMethod.GET.name(), HttpMethod.HEAD.name(), HttpMethod.OPTIONS.name());

        private final Origins origins;

        public OriginPolicy(Origins origins) {
            this.origins = origins;
        }

        public boolean isAllowed(HttpServletRequest request) {
            if (SAFE_METHODS.contains(request.getMethod())) {
                return true;
            }
            String origin = request.getHeader("Origin");
            return origin == null || origins.isApplication(origin, request);
        }
    }
}

package com.logicwarez.authz.bff;

import java.time.Clock;
import java.time.Duration;
import java.util.Optional;

import com.logicwarez.authz.session.SessionContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;

/**
 * Token relay ({@code authz.bff.token-relay.enabled}): the IAM access token of the session's user, to
 * forward a request to a separate service that verifies the token ({@code Authorization: Bearer ...}).
 * <p>
 * With the relay on, the login leaves in the session (Spring Session, hence Redis) the authorized client of the
 * OIDC registration, with access and refresh tokens; it ends with the session (logout, revocation, back-channel
 * logout).
 * An expired access token (or one expiring within {@code clock-skew}) is renewed with the refresh token and saved
 * again in the session. If the renewal fails the result is empty and the application answers {@code 401}: with the
 * refresh token expired or revoked the client is removed (a new login is needed), with the IAM unreachable it stays.
 * <pre>
 * tokens.forRequest(request, response).ifPresentOrElse(
 *         token -> forward.header("Authorization", "Bearer " + token),
 *         () -> response.setStatus(401));
 * </pre>
 */
public class SessionAccessTokens {

    private static final Logger log = LoggerFactory.getLogger(SessionAccessTokens.class);

    private final String registrationId;
    private final OAuth2AuthorizedClientRepository repository;
    private final DefaultOAuth2AuthorizedClientManager manager;

    public SessionAccessTokens(ClientRegistrationRepository registrations, BffProperties properties, Clock clock) {
        this.registrationId = properties.oidc().registrationId();
        this.repository = new HttpSessionOAuth2AuthorizedClientRepository();
        this.manager = new DefaultOAuth2AuthorizedClientManager(registrations, repository);
        Duration skew = properties.tokenRelay().clockSkew();
        // renewal only: without a client in the session no new login is started from here
        this.manager.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder()
                .refreshToken(refresh -> refresh.clockSkew(skew).clock(clock))
                .build());
    }

    /** Where the login saves the authorized client: the HTTP session. */
    OAuth2AuthorizedClientRepository repository() {
        return repository;
    }

    /**
     * Valid access token of the session's user, renewed if expired. Empty without a browser session,
     * without tokens (session opened before the relay) or if the renewal fails.
     */
    public Optional<String> forRequest(HttpServletRequest request, HttpServletResponse response) {
        Optional<SessionContext> session = SessionContext.from(request);
        if (session.isEmpty()) {
            return Optional.empty();
        }
        try {
            OAuth2AuthorizedClient client = manager.authorize(OAuth2AuthorizeRequest
                    .withClientRegistrationId(registrationId)
                    .principal(session.get().username())
                    .attribute(HttpServletRequest.class.getName(), request)
                    .attribute(HttpServletResponse.class.getName(), response)
                    .build());
            return client == null ? Optional.empty() : Optional.of(client.getAccessToken().getTokenValue());
        } catch (RuntimeException e) {
            // invalid_grant (refresh token expired or revoked): the manager already removed the session's client.
            // Other errors (IAM unreachable): the client stays, a later attempt may succeed.
            log.info("Access token not renewed for {}: {}", session.get().username(), e.getMessage());
            return Optional.empty();
        }
    }
}

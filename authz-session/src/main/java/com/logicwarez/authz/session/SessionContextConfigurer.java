package com.logicwarez.authz.session;

import java.time.Clock;

import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;

/**
 * Connects the {@link SessionContext} to a SecurityFilterChain:
 * <pre>
 * http.with(SessionContextConfigurer.sessionContext(), Customizer.withDefaults())
 *     .authorizeHttpRequests(auth -> auth.anyRequest().authenticated());
 * </pre>
 * The SecurityContext is not stored in the session: it is rebuilt from the SessionContext on every request,
 * so the session holds a single small, serializable object. 401 without a session, 403 without a permission,
 * written directly (without an error dispatch to /error, which could change the status).
 */
public class SessionContextConfigurer extends AbstractHttpConfigurer<SessionContextConfigurer, HttpSecurity> {

    public static SessionContextConfigurer sessionContext() {
        return new SessionContextConfigurer();
    }

    @Override
    public void init(HttpSecurity http) {
        http.securityContext(c -> c.securityContextRepository(new RequestAttributeSecurityContextRepository()))
            .exceptionHandling(e -> e
                .defaultAuthenticationEntryPointFor(
                    new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED), AnyRequestMatcher.INSTANCE)
                .defaultAccessDeniedHandlerFor(
                    (request, response, denied) -> response.setStatus(HttpStatus.FORBIDDEN.value()),
                    AnyRequestMatcher.INSTANCE));
    }

    @Override
    public void configure(HttpSecurity http) {
        http.addFilterAfter(new SessionContextFilter(Clock.systemUTC()), SecurityContextHolderFilter.class);
    }
}

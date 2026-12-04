package com.logicwarez.authz.session;

import java.io.IOException;
import java.time.Clock;
import java.util.Optional;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates the request with the {@link SessionContext} of the HTTP session.
 * Missing session: the request goes on unauthenticated (Spring Security answers 401).
 * Session past its absolute expiry: invalidated. Session store unreachable: 503.
 * It also runs in error dispatches (to /error) and async dispatches (event streams, Callable): otherwise the
 * authorization rule would see them as unauthenticated, and a 404 or an asynchronous response would become 401.
 */
public class SessionContextFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(SessionContextFilter.class);

    private final Clock clock;
    private final SecurityContextHolderStrategy contextHolder = SecurityContextHolder.getContextHolderStrategy();

    public SessionContextFilter(Clock clock) {
        this.clock = clock;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Optional<SessionContext> session;
        try {
            session = current(request);
        } catch (DataAccessException e) {
            log.error("Session store unreachable: {}", e.toString());
            response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
            response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
            response.getWriter().write("""
                    {"type":"about:blank","title":"Service Unavailable","status":503,"detail":"Service temporarily unavailable"}""");
            return;
        }
        session.ifPresent(s -> {
            SecurityContext context = contextHolder.createEmptyContext();
            context.setAuthentication(new SessionAuthentication(s));
            contextHolder.setContext(context);
        });
        chain.doFilter(request, response);
    }

    @Override
    protected boolean shouldNotFilterAsyncDispatch() {
        return false;
    }

    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return false;
    }

    @Override
    protected void doFilterNestedErrorDispatch(HttpServletRequest request, HttpServletResponse response,
            FilterChain chain) throws ServletException, IOException {
        doFilterInternal(request, response, chain);
    }

    private Optional<SessionContext> current(HttpServletRequest request) {
        HttpSession httpSession = request.getSession(false);
        if (httpSession == null) {
            return Optional.empty();
        }
        Optional<SessionContext> context = SessionContext.from(httpSession);
        if (context.isPresent() && context.get().isExpiredAt(clock.instant())) {
            httpSession.invalidate();
            return Optional.empty();
        }
        return context;
    }
}

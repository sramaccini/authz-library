package com.logicwarez.authz.session;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;
import java.util.stream.Stream;

/**
 * User authenticated through the BFF session.
 * Authorities: the permissions as they are (e.g. "clinical.patient.read") and the roles with the "ROLE_" prefix,
 * so hasAuthority('clinical.patient.read') and hasRole('DOCTOR') both work.
 */
public class SessionAuthentication extends AbstractAuthenticationToken {

    private final SessionContext session;

    public SessionAuthentication(SessionContext session) {
        super(authorities(session));
        this.session = session;
        setAuthenticated(true);
    }

    @Override
    public SessionContext getPrincipal() {
        return session;
    }

    @Override
    public Object getCredentials() {
        return null; // the SESSION_ID is not exposed
    }

    @Override
    public String getName() {
        return session.username();
    }

    private static List<GrantedAuthority> authorities(SessionContext session) {
        return Stream.concat(
                        session.permissions().stream().map(SimpleGrantedAuthority::new),
                        session.roles().stream().map(role -> new SimpleGrantedAuthority("ROLE_" + role)))
                .map(GrantedAuthority.class::cast)
                .toList();
    }
}

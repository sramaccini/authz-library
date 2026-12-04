package com.logicwarez.authz.session;

/**
 * User authenticated by a token ({@code Authorization: Bearer}) instead of a session: same
 * {@link SessionContext} and same authorities, rebuilt on every request and never stored. Code that reads
 * {@link SessionAuthentication} works unchanged; code that must tell them apart (for example operations allowed
 * only from the browser) checks this type.
 */
public class TokenAuthentication extends SessionAuthentication {

    /** Personal access token instead of an IAM token. */
    public static final String PERSONAL_ACCESS_TOKEN = "personal-access-token";

    private final String client;

    /** @param client the client that obtained the token ({@code azp}) or {@link #PERSONAL_ACCESS_TOKEN} */
    public TokenAuthentication(SessionContext session, String client) {
        super(session);
        this.client = client;
    }

    public String client() {
        return client;
    }
}

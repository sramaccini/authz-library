package com.logicwarez.authz.session;

import java.time.Instant;
import java.util.Optional;

/**
 * Verifies a personal access token presented as {@code Authorization: Bearer}. Implemented by
 * {@code authz-rbac}; without a bean of this type the BFF accepts only IAM tokens.
 */
public interface PersonalAccessTokenVerifier {

    /** Prefix of personal access tokens: tells a personal token from a JWT at a glance. */
    String PREFIX = "pat_";

    /** @return user and expiry of the token, empty if the token is unknown, revoked or expired */
    Optional<Owner> verify(String token);

    record Owner(String username, Instant expiresAt) {
    }
}

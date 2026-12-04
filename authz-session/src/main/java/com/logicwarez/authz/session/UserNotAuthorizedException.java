package com.logicwarez.authz.session;

/** Unknown or deactivated user, or no roles on the requested tenant. */
public class UserNotAuthorizedException extends RuntimeException {

    public UserNotAuthorizedException(String message) {
        super(message);
    }
}

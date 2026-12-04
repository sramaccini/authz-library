package com.logicwarez.authz.demo;

import com.logicwarez.authz.session.SessionContext;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Example domain API: user and permissions come from the session, without network calls. */
@RestController
public class MeController {

    @GetMapping("/api/v1/me")
    public SessionContext me(@AuthenticationPrincipal SessionContext session) {
        return session;
    }

    @GetMapping("/api/v1/patients")
    @PreAuthorize("hasAuthority('clinical.patient.read')")
    public String patients() {
        return "[]";
    }
}

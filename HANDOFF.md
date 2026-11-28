# HANDOFF — ms-authz (librerie)

Note per chi continua il lavoro. Leggi prima `README.md` (moduli, contratto con il front end, avvio locale) e
`CHANGELOG.md`. Fonte dei requisiti originari: `docs/specifiche_architetturali_bff_auth_service.md`.
L'utente è Simone. Lavora in italiano, tono tecnico.

## Stato

**2026-11-29 — 2.8.0** (elenco dei ruoli con quelli di base, flag base nell'amministrazione; 2.7.0 il 2026-11-25: ruoli operativi, uno alla volta, per l'ADR-28 di Quadrava; 2.6.0 il 2026-11-19: pseudonimizzazione degli utenti, email dal claim IAM; 2.5.0 il 2026-11-18: token relay, licenza MPL-2.0; 2.4.0 il 2026-11-18: login recente, limite delle sessioni; 2.3.0 il 2026-11-18: sessioni dell'utente, back-channel logout OIDC; 2.2.0 il 2026-11-12: permessi dell'applicazione, schema dedicato, accesso con token, directory del tenant, token personali; 2.1.0 il 2026-11-01, 2.0.0 e 2.0.1 il 2026-10-31), groupId e package `com.logicwarez.authz` (le pubblicazioni dello stesso giorno con `com.enterprise.authz` 2.0.0 e `it.logicware.authz` 3.0.0 sono ritirate). Repository github.com/sramaccini/authz-library, branch `master`. Le librerie
(`authz-session`, `authz-rbac`, `authz-bff`, esempio `examples/authz-demo-app`) hanno sostituito i servizi della 1.x,
eliminati su indicazione dell'utente (erano in `legacy/`; restano nella storia git fino al commit `0074f15`).

Fatto il 2026-10-31, su richiesta di Quadrava (`PiattaformaLowCode/docs/handoff-opendevtrack.md`, sezione "What
ms-authz must adapt", punti 1-8; prima consumatrice OpenDevTrack):
1. `POST /logout` → `{"redirect"}`; 2. `/bff/login?return=` con verifica dell'origine (`400` Problem);
3. `/authz/capabilities` e `/authz/check`; 4. permessi `dominio.risorsa.azione` (migrazione `V3`);
5. `401` senza sessione, CSRF `XSRF-TOKEN`/`X-XSRF-TOKEN`, `X-Permissions-Version` su ogni risposta;
6. `tenants`/`currentTenant` in `/bff/user`, `POST /bff/tenant`, login sull'ultimo tenant usato;
7. stream di eventi: solo configurazione (`spring.mvc.async.request-timeout: -1`), documentata;
8. `server.forward-headers-strategy=framework` documentato, origine pubblica del BFF ammessa come `return`.

Fatto il 2026-11-12, su richiesta di OpenDevTrack (`OpenDevTrack/docs/README.md`, richieste A1-A6; A3 era nella 2.1.0):
A1 `PermissionContributor` (`EffectivePermissions` per capabilities, check e versione); A2 `authz.rbac.schema`
(`RbacJdbc` qualifica le tabelle); A4 `authz.bff.bearer` (`BearerTokenFilter`, `TokenAuthentication` sottoclasse di
`SessionAuthentication` perché OpenDevTrack controlla `instanceof SessionAuthentication`); A5 `TenantDirectory` e
`authz.rbac.directory.permission`; A6 `authz.rbac.tokens` (migrazione `V4`, `PersonalAccessTokenVerifier`). Quando
OpenDevTrack adotta la 2.2.0 può togliere i suoi `TenantUsers` e `BearerTokenSecurity`.

Fatto il 2026-11-18, richiesta A7 di OpenDevTrack (ASVS 3.3.3, 3.3.4; issue sramaccini/open-devtrack#10):
`/bff/sessions` (`UserSessions`), `authz.bff.backchannel-logout` (`BackChannelLogout`: indice `sid`/`sub` → utente
su Redis, `jti` usato una volta), `GET /bff/admin/users/{username}/sessions`. Formato del logout token verificato
con Keycloak 26 (`typ: logout+jwt`, `sid`, `sub`, `events`).

Fatto il 2026-11-18 (2.4.0), richieste A8 e A9 di OpenDevTrack (ADR-24): `authz.bff.recent-login` e
`/bff/login?max_age=` (`SessionGuards`; `max_age=0` verificato su Keycloak 26), `authz.bff.session-rate-limit`.

Fatto il 2026-11-18 (2.5.0), richiesta di Quadrava CE (BFF di riferimento che inoltra a servizi separati):
`authz.bff.token-relay` e `SessionAccessTokens` (client autorizzato in `HttpSessionOAuth2AuthorizedClientRepository`,
impostato su `oauth2Login` da `BffConfigurer`; il `LoginSuccessHandler` non lo elimina).

Fatto il 2026-11-19 (2.6.0), richiesta A10 di OpenDevTrack (GDPR,
issue sramaccini/open-devtrack#24). Aggiunti `RbacAdminService.forgetUser` (pseudonimizza l'audit del tenant ed
elimina l'utente rimasto senza ruoli) e `findUser` (`Optional`, non lancia eccezioni). Da Quadrava (2.5.0 verificata
dal vivo): email della sessione dal claim `email` dello IAM quando il resolver non la dà.

Fatto il 2026-11-25 (2.7.0), richiesta di Quadrava CE (ADR-28, ruoli operativi): `app_role.is_base` e
`app_user.last_role_code` (migrazione `V5`), `POST /bff/role`, `operationalRoles`/`currentRole` in `/bff/user`,
`X-Active-Role` dal ruolo della sessione (`ActiveRoleFilter`), il ruolo nella versione dei permessi. Il BFF di riferimento di Quadrava (`reference/bff`) è sulla 2.7.0.

Fatto il 2026-11-29 (2.8.0): `GET /authz/roles` con i ruoli di base (`SessionContext.baseRoles`, `authz.yaml` 0.2.0
di Quadrava) e il flag `base` nell'API di amministrazione dei ruoli. Pubblicazione su Maven Central pronta (profilo
`central`, richiesta A11 di OpenDevTrack, issue #29) ma spenta: aspetta l'account sul Central Portal, il namespace
`com.logicwarez` verificato via DNS e i segreti del repository (README, sezione "Release"). Fino ad allora, solo
GitHub Packages.

Verifiche: 88 test con `mvn install`. `BffContractTest` e `BffBearerTest` provano il contratto via HTTP;
`RbacPostgresTest`, `RbacSchemaTest`, `BffRedisTest` e `BffBearerRateLimitTest` usano PostgreSQL e Redis veri con Testcontainers (serve Docker, altrimenti sono saltati);
`AdminOpenApiTest` rigenera la definizione OpenAPI e fallisce se `docs/authz-admin-openapi-spec.json` non è
aggiornata. Il 2026-10-31, prova
end-to-end con Keycloak, Redis e PostgreSQL reali e l'app demo: kit `conformance:bff` di Quadrava 13/13 con e senza
sessione, ultimo tenant ricordato tra due login, logout con `id_token_hint`, revoca delle sessioni, escalation del
delegato bloccata. Trovato e corretto nell'end-to-end: con Boot 4 le proprietà `spring.session.redis.*` sono
ignorate (la revoca rispondeva sempre `501`); si usano `spring.session.data.redis.*`.

## Ambiente di questa macchina

- JDK 25: `C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot` (non è nel PATH: `java` è la 21).
  `export JAVA_HOME="/c/Program Files/Eclipse Adoptium/jdk-25.0.5.8-hotspot"`.
- `TEMP` in formato corto 8.3: `export JAVA_TOOL_OPTIONS='-Djdk.net.unixdomain.tmpdir=C:\tmp\ud'` prima di `mvn`, e
  `-Djdk.net.unixdomain.tmpdir=C:\tmp\ud` per avviare l'app. Problema della macchina: non va nei pom.
- Node non è nel PATH: `~/AppData/Roaming/fnm/node-versions/v24.22.0/installation/node.exe` (per i kit di Quadrava).
- Niente `gh` e niente Python.
- Sulle porte 8180 (Keycloak) e 8090 (`quadrava-runtime`) girano container di altri progetti: per l'end-to-end si
  usa un progetto compose separato con porte spostate (`docker compose -p authzlib -f docker-compose.yml -f <override>`,
  Keycloak 18180, PostgreSQL 15432, Redis 16379; `.env` con valori di test generati, gitignored).
- Commit solo a nome dell'utente, `Simone Ramaccini <s.ramaccini@gmail.com>` (impostato nel `git config` del repo:
  quello globale ha un altro indirizzo): unico autore, nessun trailer `Co-Authored-By` né altre attribuzioni, in
  commit, tag, release, file e note.

## Decisioni prese (non cambiarle senza parlarne con l'utente)

1. **Librerie da incorporare**, non servizi: BFF, RBAC e API nello stesso processo; niente `X-Session-ID` né gateway.
2. **Contratti di Quadrava**: nomi e forme li decide Quadrava (`contracts/bff.yaml`, `authz.yaml`); ms-authz si
   adegua. Quadrava non va modificata da questa sessione.
3. **Sessione Spring Session su Redis** (`repository-type: indexed`, per la revoca), cookie `HttpOnly`,
   `SameSite=Lax` (il ritorno dallo IAM è cross-site). Timeout di inattività scorrevole più scadenza assoluta
   (`authz.bff.session.absolute-timeout`). Il SecurityContext non va in sessione: si ricostruisce dal `SessionContext`.
4. **CSRF a token** (Spring `csrf.spa()`, cookie `XSRF-TOKEN` leggibile) più controllo `Origin` come difesa in
   profondità: un `Origin` estraneo dà `403`, un `Origin` assente decide il solo token.
5. **Pagina di ritorno del login** solo nelle origini `authz.bff.frontend.allowed-origins` o nell'origine pubblica
   del BFF (niente open redirect).
6. **Tenant**: il login non chiede mai il tenant (ultimo usato, poi il primo per codice); il cambio è
   `POST /bff/tenant`, mai GET. Il cambio non rigenera l'id di sessione e mantiene la scadenza assoluta del login.
7. **Permessi** `dominio.risorsa.azione`, minuscolo, senza trattini; quelli che finiscono in `global` sono solo di
   `GLOBAL_ADMIN`. Vincolo `ck_permission_code_format` `NOT VALID` (non blocca dati esistenti in altro formato).
8. **Versione dei permessi**: primi 16 caratteri esadecimali dello SHA-256 dei permessi ordinati; `app` di
   `/authz/capabilities` è obbligatorio ma non filtra (come nell'implementazione di riferimento di Quadrava).
9. Utente inesistente, disattivato o senza ruoli → `access_denied` (niente user enumeration).
10. Accesso al DB con JdbcClient (niente JPA); Flyway con history propria `authz_schema_history`; dati demo solo nel
    profilo `dev` dell'esempio (`out-of-order` perché i seed hanno versioni V99+).
11. **Amministrazione RBAC**: amministratori delegati per tenant e globale; catalogo dei permessi solo da
    migrazioni; ruoli di sistema non modificabili; nessuno modifica la propria utenza; audit in `rbac_audit` nella
    stessa transazione; effetto al login successivo, revoca per l'effetto immediato.
12. **Logout sullo IAM** (RP-initiated, `id_token_hint`): l'ID token resta in sessione, access e refresh token no.
13. **Rate limiting del login**: per IP, contatore su Redis, fail-open.
14. **Distribuzione**: GitHub Packages (Maven) dal workflow `release.yml` su tag `vX.Y.Z` uguale alla versione dei
    pom; l'esempio non si pubblica. groupId e package Java `com.logicwarez.authz` (decisione dell'utente).

## Prossimi passi suggeriti

1. Retention e protezione del registro di audit (GDPR).
2. Valutare un BOM (`authz-bom`) se le applicazioni consumatrici diventano più di una.
3. Il back-channel logout del realm di sviluppo punta solo all'app demo (`8080`): Keycloak ammette un solo URL per
   client, un'applicazione su un'altra porta (Quadrava runtime su `8090`) ne vuole uno suo o un altro client.
4. Il `type` dei Problem dell'API di amministrazione è ancora `urn:problem:auth-service:<codice>` (nome della 1.x):
   cambiarlo è una modifica del contratto, da concordare con chi lo usa.

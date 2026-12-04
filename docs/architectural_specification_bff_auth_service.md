# Architectural Specification: Backend-for-Frontend (BFF) Pattern with Session Store and Authorization Microservice

> Historical document: the original requirements of the 1.x services. Since 2.0.0 ms-authz is a set of libraries
> embedded in the application (no gateway, no `X-Session-ID`); see `README.md` and `HANDOFF.md` for the current
> design.

## 1. Architecture overview

This architecture implements a **Stateful / Session-Based** security model towards the Frontend (Browser/SPA) and a
**Distributed Session Look-up** approach towards the internal domain microservices.

The system clearly separates responsibilities:
* **Central IAM (e.g. Keycloak, Entra ID):** handles user authentication (identity, credentials, MFA).
* **BFF (Backend-for-Frontend):** handles the browser session with secure cookies, performs the Token Exchange /
  Login through the IAM and handles the delegation of authorization.
* **Authorization Microservice (Auth-Service):** handles the data model of fine-grained roles/permissions and
  populates the session state on Redis.
* **Redis Cluster:** acts as the **Distributed Session Store** holding roles, permissions and user context.
* **Domain Microservices:** validate incoming requests by fetching the security context from Redis (with local L1
  caching).

---

## 2. Flow diagram (Sequence Diagram)

```
[ Frontend (SPA) ]     [ BFF Gateway ]     [ IAM (Identity) ]     [ Auth-Service ]     [ Redis Cluster ]     [ Domain Service ]
        |                    |                    |                     |                     |                    |
        |--- 1. Login ------>|                    |                     |                     |                    |
        |                    |--- 2. Auth OAuth ->|                     |                     |                    |
        |                    |<-- 3. Access Token-|                     |                     |                    |
        |                    |                     |                    |                     |                    |
        |                    |--- 4. Role enrichment (Username) ------->|                     |                    |
        |                    |                                          |--- 5. Query DB ---->|                    |
        |                    |                                          |<-- 6. Roles/Perms --|                    |
        |                    |--- 7. Create Session (SessionID, Roles, Context) -------------->|                    |
        |<-- 8. Set-Cookie --|                                                                |                    |
        |    (HttpOnly)      |                                                                |                    |
        |                    |                                                                |                    |
        |--- 9. Request ---->|                                                                |                    |
        |  (Cookie Session)  |--- 10. Forward Request (Header: X-Session-ID) ------------------------------------>|
        |                    |                                                                |<-- 11. Fetch Auth -|
        |                    |                                                                |--- 12. Context --->|
        |<-- 13. Response ---|<-----------------------------------------------------------------------------------|
```

---

## 3. Component technical specifications

### 3.1. Frontend <-> BFF
* **Authentication:** `SESSION_ID` cookie with the following mandatory flags:
  * `HttpOnly = true` (full protection from XSS attacks).
  * `Secure = true` (sent only over HTTPS).
  * `SameSite = Strict` (protection from CSRF attacks).
* **Cross-Origin:** the BFF and the SPA must live under the same primary domain (e.g. `app.company.com` and
  `api.company.com`).

### 3.2. BFF (Backend-for-Frontend)
The BFF acts as the session orchestrator:
1. It intercepts the IAM's response after authentication and extracts the identity (Username/Subject).
2. It calls the **Auth-Service** to fetch the full tree of roles and permissions associated with the username.
3. It generates a unique `SESSION_ID` (UUID v4 / cryptographically secure random string).
4. It saves the session data structure in **Redis** with a configurable Time-To-Live (TTL) (e.g. 30-60 minutes).
5. It answers the Frontend by setting the session cookie.
6. For all subsequent application calls, it validates the session cookie and forwards the request to the downstream
   microservices, adding the HTTP header:
   `X-Session-ID: <SESSION_UUID>`

### 3.3. Authorization Microservice (Auth-Service)
* **Purpose:** manage the domain of application roles and permissions.
* **Database:** relational RDBMS (PostgreSQL) with an RBAC (Role-Based Access Control) model.
* **Exposed API:**
  * `POST /api/v1/auth/enrich`
  * **Input payload:** `{"username": "string"}`
  * **Output payload:** JSON with the list of roles, fine-grained permissions and organizational context
    (tenant/health authority).

### 3.4. Cache management (Redis)
The data saved in Redis must follow a standard JSON / Hash structure to allow shared access between the BFF and the
microservices.

**Redis key structure:** `session:<SESSION_ID>`

**Example of the session payload in Redis:**
```json
{
  "session_id": "c83b860d-4581-4246-86d7-e07584bd3bc1",
  "username": "mario.rossi",
  "email": "mario.rossi@company.com",
  "tenant_id": "ASL_MILANO_1",
  "roles": [
    "DOCTOR",
    "CUP_OPERATOR"
  ],
  "permissions": [
    "patient:read",
    "patient:write",
    "prescription:create"
  ],
  "created_at": "2026-10-27T10:00:00Z",
  "expires_at": "2026-10-27T10:30:00Z"
}
```

---

## 4. Strategy in the domain microservices (L1 / L2 cache)

To keep Redis from becoming a single point of failure or an I/O bottleneck:

1. **L2 cache (Redis):** the microservice receives `X-Session-ID`, queries Redis and downloads the session payload.
2. **L1 cache (in-memory local cache):**
   * The microservice stores the session context, keyed by `X-Session-ID`, in a local cache (e.g. Caffeine for Java,
     node-cache for Node.js).
   * **L1 cache TTL:** very short (e.g. **5 - 10 seconds**).
   * **Benefit:** if the same session makes 50 parallel calls to load a dashboard, only 1 request hits Redis; the
     other 49 use local memory.

---

## 5. Session revocation and logout

* **User logout:** when the user logs out, the BFF immediately deletes the `session:<SESSION_ID>` key from Redis and
  invalidates the cookie in the browser.
* **Immediate revocation of permissions:** an administrator or a system event can delete the key from Redis. Within
  at most the L1 cache TTL (5-10 seconds at most), the user loses access on every microservice of the architecture.

---

## 6. DDL schema of the authorization database (PostgreSQL)

```sql
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE app_user (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(150) UNIQUE NOT NULL,
    email VARCHAR(255),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE app_role (
    id SERIAL PRIMARY KEY,
    role_code VARCHAR(100) UNIQUE NOT NULL,
    description VARCHAR(255)
);

CREATE TABLE app_permission (
    id SERIAL PRIMARY KEY,
    permission_code VARCHAR(100) UNIQUE NOT NULL, -- e.g.: "patient:read"
    description VARCHAR(255)
);

CREATE TABLE role_permission (
    role_id INTEGER REFERENCES app_role(id) ON DELETE CASCADE,
    permission_id INTEGER REFERENCES app_permission(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE user_role (
    user_id UUID REFERENCES app_user(id) ON DELETE CASCADE,
    role_id INTEGER REFERENCES app_role(id) ON DELETE CASCADE,
    tenant_id VARCHAR(50) DEFAULT 'DEFAULT',
    PRIMARY KEY (user_id, role_id, tenant_id)
);

CREATE INDEX idx_user_role_user ON user_role(user_id);
CREATE INDEX idx_app_user_username ON app_user(username);
```

---

## 7. Implementation requirements for developers / code generation

Whoever receives this document to implement the system must:
1. **BFF microservice:**
   * Expose the OAuth2/OIDC callback endpoint.
   * Integrate a high-performance Redis client.
   * Handle `401 Unauthorized` when the session is expired or missing in Redis.
2. **Auth microservice:**
   * Expose a fast, protected REST endpoint to load roles by username.
   * Run SQL queries with joins optimized on the indexes described in the DDL.

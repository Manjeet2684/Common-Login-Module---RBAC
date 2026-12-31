# Common Login Module | RBAC

**A reusable REST authentication and authorization backend in Java and Spring Boot.**

![Java 17](https://img.shields.io/badge/Java-17-ED8B00?style=flat-square) ![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.1.4-6DB33F?style=flat-square) ![Spring Security](https://img.shields.io/badge/Spring%20Security-RBAC-2E7D32?style=flat-square) ![H2](https://img.shields.io/badge/Database-H2%20demo-506784?style=flat-square)

> Authentication proves who is calling; authorization determines what the caller can do. This project demonstrates both, with current database-backed roles rather than trusting role data supplied by a client.

[Architecture](#architecture) · [API access](#role-and-endpoint-matrix) · [Run locally](#run-locally) · [Tests](#tests) · [Security boundaries](#security-boundaries-and-limitations)

**Review status:** This README describes the unmerged hardening branch in [PR #1](https://github.com/Manjeet2684/Common-Login-Module---RBAC/pull/1), not the original `main`. It is a local portfolio demo, not a production identity provider.

## What it does

- Public registration and login issue signed, expiring JWTs. Self-registration always grants `USER`.
- A stateless Spring Security filter validates the token and reloads account status and authorities from the database on each request. A role revocation therefore applies on the next request, even with an existing token.
- Method-level authorization protects moderator and admin endpoints; a user can read only their own profile unless they are an administrator.
- Administrators can grant or revoke moderator access. Administrator provisioning is explicit and operator-controlled, not exposed as a public API.
- DTO validation, unique username/email constraints, BCrypt password storage, and structured JSON error responses.
- Automated Spring Boot/MockMvc tests, Maven build, runtime container, and HTTP smoke test.

## Stack

Java 17 · Spring Boot 4.1.4 · Spring Security · Spring Data JPA/Hibernate · JJWT · H2 · Maven · JUnit · MockMvc

## Architecture

![Request flow and database model: REST client, JWT filter, current account roles, method-level authorization, AuthService, JPA and H2; users to user_roles](docs/assets/auth-flow-data-model.svg)

The diagram is based on the implemented Spring Security filter, controllers, service and JPA entity; it is not a deployment diagram or an application screenshot.

| Layer | Responsibility |
| --- | --- |
| [SecurityConfig](src/main/java/common_login/module/config/SecurityConfig.java) | Stateless request authentication, JSON errors and endpoint security |
| [JwtAuthenticationFilter](src/main/java/common_login/module/security/JwtAuthenticationFilter.java) / [JwtService](src/main/java/common_login/module/security/JwtService.java) | Signed access tokens, issuer/expiry validation, current account lookup |
| [AuthController](src/main/java/common_login/module/controller/AuthController.java) / [UserController](src/main/java/common_login/module/controller/UserController.java) | Public auth endpoints, protected resources, role and ownership checks |
| [AuthService](src/main/java/common_login/module/service/AuthService.java) | Validate registration, hash passwords, issue tokens, update permitted roles |
| [User](src/main/java/common_login/module/domain/User.java) / [DataInitializer](src/main/java/common_login/module/config/DataInitializer.java) | JPA user/role mapping; opt-in initial administrator |

### Request lifecycle

1. **Register or log in:** registration accepts only `USER`; login authenticates against the stored BCrypt hash. Each successful request returns a signed, expiring bearer token.
2. **Call a protected endpoint:** the filter verifies the token, loads the current account by username and checks an account binding derived from its current credential. Disabled accounts, stale tokens from recreated accounts and legacy tokens without the binding cannot authenticate. The credential hash itself is never included in the JWT.
3. **Authorize:** Spring Security uses fresh database authorities and method-level access rules, including ownership checks. JWT role claims are informational, not the authorization source.
4. **Change a role:** an administrator can grant or revoke `MODERATOR` on a non-admin account. A transaction-scoped user-row lock serializes simultaneous writes to that account's role collection. The next authenticated request uses the committed roles, including requests carrying an existing token.

### Database model

The JPA mapping uses `users` with a unique username and email, and a `user_roles` element collection with a user reference and string-valued role. Roles are an enum, not a separate entity or configurable permissions table. The database contains a password hash, not plaintext passwords; the profile response DTO omits the hash.

## Role and endpoint matrix

| Method and path | Anonymous | USER | MODERATOR | ADMIN |
| --- | --- | --- | --- | --- |
| POST `/api/auth/register` | Yes | Yes | Yes | Yes |
| POST `/api/auth/login` | Yes | Yes | Yes | Yes |
| GET `/api/auth/me` | 401 | Yes | Yes | Yes |
| GET `/api/users/{id}` | 401 | Own | Own | Any |
| GET `/api/moderator/reports` | 401 | 403 | Yes | Yes |
| GET `/api/admin/dashboard` | 401 | 403 | 403 | Yes |
| GET `/api/users` | 401 | 403 | 403 | Yes |
| PUT `/api/users/{id}/roles` | 401 | 403 | 403 | Non-admin targets |

## Run locally

Requirements: JDK 17+, Git, Internet access for the first Maven dependency download. No separate Maven installation is required.

```powershell
git clone --branch portfolio/rbac-hardening-20261227 https://github.com/Manjeet2684/Common-Login-Module---RBAC.git
cd Common-Login-Module---RBAC
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$env:APP_JWT_SECRET = [Convert]::ToBase64String($bytes)
.\mvnw.cmd spring-boot:run
```

macOS/Linux:

```bash
export APP_JWT_SECRET="$(openssl rand -base64 32)"
./mvnw spring-boot:run
```

For macOS/Linux, clone the same review branch first. API base URL: `http://localhost:8080`. The default H2 database is in memory; restarting the application discards users and roles. Use a fresh signing secret for each new disposable database; discard tokens from earlier demo sessions. There is no public H2 console and no pre-created privileged account.

### Opt-in initial administrator

Before starting the application, set these environment variables. Choose your own unique administrator name and email and a strong password of at least 12 characters (maximum 72 UTF-8 bytes).

| Environment variable | Purpose |
| --- | --- |
| `APP_JWT_SECRET` | Required Base64-encoded random key, at least 32 decoded bytes |
| `APP_BOOTSTRAP_ADMIN_ENABLED` | Set to `true` only to explicitly create/verify the initial administrator |
| `APP_BOOTSTRAP_ADMIN_USERNAME` | Administrator username |
| `APP_BOOTSTRAP_ADMIN_EMAIL` | Administrator email |
| `APP_BOOTSTRAP_ADMIN_PASSWORD` | Administrator password |
| `APP_JWT_EXPIRATION_MS` | Optional expiry (default 3,600,000 ms) |
| `APP_JWT_ISSUER` | Optional issuer (default `common-login-module`) |

The bootstrap operation never promotes an existing normal account or resets a password. With a persistent database, turn bootstrap off after provisioning. For the in-memory demo, provisioning is required again after restart.

**Upgrading from the original repository:** the old version automatically created demo accounts and permitted clients to choose privileged roles. Upgrading does not silently delete or demote existing accounts; if you have used a persistent database, review existing ADMIN/MODERATOR memberships and remove or rotate any old demo credentials before deploying. Generate a fresh Base64 signing secret, especially if a previous key was ever committed or shared. Legacy access tokens without an account binding are rejected; users must log in again. Do not reuse a raw-text key.

### Example API requests (PowerShell)

```powershell
$base = 'http://localhost:8080'
$registration = Invoke-RestMethod -Method Post -Uri "$base/api/auth/register" `
  -ContentType 'application/json' -Body (@{
    username = 'alice'
    email = 'alice@example.invalid'
    password = 'LocalDemoPassword123!'
  } | ConvertTo-Json)

$login = Invoke-RestMethod -Method Post -Uri "$base/api/auth/login" `
  -ContentType 'application/json' -Body (@{
    username = 'alice'
    password = 'LocalDemoPassword123!'
  } | ConvertTo-Json)

$headers = @{ Authorization = "Bearer $($login.accessToken)" }
Invoke-RestMethod -Uri "$base/api/auth/me" -Headers $headers
```

Registering with `roles: ["ADMIN"]` or `["MODERATOR"]` is rejected with HTTP 400. An administrator can use `PUT /api/users/{id}/roles` with `{"roles":["MODERATOR"]}` to grant moderator access and `{"roles":["USER"]}` to revoke it. An administrator cannot create another ADMIN or modify an ADMIN account using this endpoint.

Response conventions: 201 registration; 200 login/read/update; 400 invalid input (including known duplicate username/email); 401 authentication failure; 403 insufficient permission; 404 missing resource; 405 unsupported HTTP method (with `Allow` header); 406 unsupported response format (empty body); 409 database integrity conflict (including a concurrent duplicate registration); 415 unsupported request content type. These client errors are not reported as server failures.

## Tests

**Recorded verification:** [GitHub Actions run 53029817780](https://github.com/Manjeet2684/Common-Login-Module---RBAC/actions/runs/53029817780) on commit `e64cb94` passed 45 tests (zero failures, errors or skips), Java 17 compilation, packaging, resolved runtime dependency inventory, container build and real HTTP smoke checks. This includes account-recreation, legacy-token, test-data-source, concurrent-role-update, disposable restart compatibility, and HTTP error-contract regressions. The new method/media tests reproduced two erroneous HTTP 500 responses on [baseline run 53029670448](https://github.com/Manjeet2684/Common-Login-Module---RBAC/actions/runs/53029670448); the corrected API returns 405 and 415, and the 406 negotiation check passes without attempting a JSON error response. Results apply to the tested implementation, not a production-security guarantee.

```bash
./mvnw -B -ntp clean verify
```

Windows: `.\mvnw.cmd -B -ntp clean verify`.

Spring integration tests import an explicit disposable in-memory H2 data source, not an environment-configured connection. A regression checks that overridden JDBC URLs cannot redirect this test data source. Use an isolated test environment without real credentials. It covers registration/login, role and ownership boundaries, forbidden public privilege assignment, signed token validation, disabled users with existing tokens, malformed input, concurrent duplicate signup, secure startup, and explicit admin provisioning including safe handling of existing accounts. The disposable restart fixture uses the unchanged `users`/`user_roles` mapping, verifies a pre-existing account's ID/credential/roles survive two application starts and rejects the old token format; it is not a migration test against an actual historical binary or live database.

CI runs these tests, packages the application, builds a non-root runtime container, and exercises the running container with a disposable HTTP smoke test. No real credentials are stored in workflows.

| Regression scenario | Expected behavior |
| --- | --- |
| Public signup requests ADMIN or MODERATOR | HTTP 400 |
| Unauthenticated / unauthorized admin access | HTTP 401 / 403 |
| Authorized admin grants, then revokes MODERATOR | Existing bearer token gains, then loses access on the next request |
| Concurrent duplicate signup | Exactly one account; conflicting write rejected |
| Unsupported HTTP method / request media type / response format | 405 with `Allow` / 415 / 406 |
| Disabled account carrying a valid token | Authentication denied |
| Recreated account or legacy token without credential binding | Old token rejected; new login works |
| External JDBC URL override in Spring integration tests | Explicit in-memory H2 connection remains in use |
| Eight simultaneous admin grant/revoke rounds across both initial role states | Both writes succeed; role rows remain coherent and unique; subsequent revoke denies access |
| Existing account in a shared disposable H2 restart fixture | ID, password hash and roles retained; legacy token rejected; fresh login succeeds |

### Dependency verification

Spring Boot 4.1.4 follows the [December 2026 security patch release](https://spring.io/blog/2026/12/17/spring-boot-4-1-4-available-now/). The CI runtime tree confirms Spring Security 7.1.4, Spring Framework 7.0.12, Tomcat 11.0.30 and the same-line Jackson BOM overrides **2.21.10** and **3.1.10**. The Jackson overrides address vendor-listed JSON parser and databind issues ([2.x release notes](https://github.com/FasterXML/jackson/wiki/Jackson-Release-2.21.10), [3.x release notes](https://github.com/FasterXML/jackson/wiki/Jackson-Release-3.1.10)). Run `./mvnw -B -ntp dependency:tree -Dscope=runtime` to inspect the actual runtime versions. This targeted advisory check is not an exhaustive vulnerability scan; review the dependency inventory periodically and before any production use.

The [HTTP smoke script](scripts/smoke-test.py) exercises a disposable bootstrapped local instance. Never use it against a non-disposable service, because it creates accounts and changes roles.

### Docker (local disposable demo)

After Maven builds the executable jar:

```bash
docker build -t common-login-rbac:local .
export APP_JWT_SECRET="$(openssl rand -base64 32)"
docker run --rm -p 127.0.0.1:8080:8080 -e APP_JWT_SECRET common-login-rbac:local
```

Pass the optional bootstrap variables as additional `-e VARIABLE_NAME` flags if you need an administrator.

## Security boundaries and limitations

**Release gate:** PR #1 remains unmerged pending repository-owner approval. The targeted demo regressions, same-user concurrency fix, dependency patch checks and disposable restart fixture passed. Production deployment would additionally require actual persistent-database migration and privileged-account review, ongoing vulnerability scanning, deployment-specific account lifecycle controls and operator approval.

- Use HTTPS outside local development, a strong secret stored in a secret manager, database backups and managed schema migrations before real deployment.
- Default H2 storage is intentionally ephemeral; tests do not claim PostgreSQL/MySQL compatibility.
- Bearer tokens are not refresh tokens; there is no individual token revocation or logout endpoint, MFA, email verification, password reset, account lifecycle API or login rate limiter. Disabled account/role checks occur on each request; requests already authorized may finish. Rotate the signing key to invalidate all existing tokens.
- Browser cross-origin access is not configured; add an explicit origin allowlist when integrating a separate frontend.
- This is a portfolio authentication demo, not a production identity provider or audited security product.

## Project layout

```text
src/main/java/common_login/module/
  config/       Security configuration and administrator bootstrap
  controller/   Authentication and user APIs
  domain/       JPA user entity and roles
  dto/          Request / response models
  exception/    JSON error handling
  repository/   Database access
  security/     JWT service, filter and user details
  service/      Auth and role operations
src/test/       Security and authentication regression tests
scripts/        Disposable HTTP smoke test
.github/        Continuous integration
```

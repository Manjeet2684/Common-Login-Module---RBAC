# Common Login Module — RBAC

A reusable Java/Spring Boot REST authentication service with JWT access tokens, BCrypt password hashing, and role-based access control (RBAC). It demonstrates a common backend problem: verifying identity, protecting resources, and granting permissions without trusting roles supplied by a client.

## What it does

- Public registration and login issue signed, expiring JWTs. Self-registration always grants `USER`.
- A stateless Spring Security filter validates the token and reloads account status and authorities from the database on each request. A role revocation therefore applies on the next request, even with an existing token.
- Method-level authorization protects moderator and admin endpoints; a user can read only their own profile unless they are an administrator.
- Administrators can grant or revoke moderator access. Administrator provisioning is explicit and operator-controlled, not exposed as a public API.
- DTO validation, unique username/email constraints, BCrypt password storage, and structured JSON error responses.
- Automated Spring Boot/MockMvc tests, Maven build, runtime container, and HTTP smoke test.

## Stack

Java 17 · Spring Boot 4.1 · Spring Security · Spring Data JPA/Hibernate · JJWT · H2 · Maven · JUnit · MockMvc

## Architecture

```mermaid
flowchart LR
    Client["API client"] --> Filter["Spring Security / JWT filter"]
    Filter --> Controllers["REST controllers"]
    Controllers --> Service["Auth and user service"]
    Service --> Repo["JPA repository"]
    Filter --> Repo
    Repo --> DB[("Database")]
    Service --> JWT["JWT signing / BCrypt"]
```

The JWT establishes identity; current database roles determine authorization. Role claims in a token are informational and may become stale.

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
git clone https://github.com/Manjeet2684/Common-Login-Module---RBAC.git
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

API base URL: `http://localhost:8080`. The default H2 database is in memory; restarting the application discards users and roles. There is no public H2 console and no pre-created privileged account.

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

**Upgrading from the original repository:** the old version automatically created demo accounts and permitted clients to choose privileged roles. Upgrading does not silently delete or demote existing accounts; if you have used a persistent database, review existing ADMIN/MODERATOR memberships and remove or rotate any old demo credentials before deploying. Generate a fresh Base64 signing secret, especially if a previous key was ever committed or shared. Do not reuse a raw-text key.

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

Response conventions: 201 registration; 200 login/read/update; 400 invalid input (including known duplicate username/email); 401 authentication failure; 403 insufficient permission; 404 missing resource; 409 database integrity conflict (including a concurrent duplicate registration).

## Tests

```bash
./mvnw -B -ntp clean verify
```

Windows: `.\mvnw.cmd -B -ntp clean verify`.

The test suite uses isolated, in-memory H2 databases and test-only accounts. It covers registration/login, role and ownership boundaries, forbidden public privilege assignment, signed token validation, disabled users with existing tokens, malformed input, concurrent duplicate signup, secure startup, and explicit admin provisioning including safe handling of existing accounts.

CI runs these tests, packages the application, builds a non-root runtime container, and exercises the running container with a disposable HTTP smoke test. No real credentials are stored in workflows.

### Docker (local disposable demo)

After Maven builds the executable jar:

```bash
docker build -t common-login-rbac:local .
export APP_JWT_SECRET="$(openssl rand -base64 32)"
docker run --rm -p 127.0.0.1:8080:8080 -e APP_JWT_SECRET common-login-rbac:local
```

Pass the optional bootstrap variables as additional `-e VARIABLE_NAME` flags if you need an administrator.

## Security boundaries and limitations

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

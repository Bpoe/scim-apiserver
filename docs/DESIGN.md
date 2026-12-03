# SCIM API Server — Design and Implementation Specification

## 1. Objective

Build a small, standalone, self-hostable identity service. It owns tenant directories, domain namespaces, user accounts, credentials, and group membership. It provides a standards-based HTTP interface for provisioning users and retrieving the identity of an authenticated caller.

The Identity Service is a reusable, independently deployable application component that provides user directory management and authentication. It is intended to be deployed as part of a consuming application’s infrastructure, rather than as a centralized, cross-application identity platform. The service owns identity data but has no knowledge of application-specific resources or their lifecycle.

The service must not require an external identity provider.

### Project naming

| Component | Name |
|---|---|
| Project | SCIM API Server |
| Git repository | `scim-apiserver` |
| Executable | `scim-apiserver` |
| Container image | `scim-apiserver` |
| Kubernetes Service | `scim-apiserver` |

Use `scim-apiserver` consistently for technical identifiers. The name reflects the service’s primary SCIM API and its role as a reusable infrastructure component, rather than a standalone identity management platform.

### Decisions

| Area | Decision |
|---|---|
| Implementation | Go; one deployable service; all routine administration via REST APIs |
| Persistence | PostgreSQL only |
| User provisioning | SCIM 2.0 (RFC 7643 and RFC 7644) |
| Authentication | HTTP Basic authentication (RFC 7617) for all API endpoints. The production deployment boundary provides TLS. |
| Current identity | SCIM `GET /v2/Me` |
| Tenancy | Multi-tenant from inception; exactly one tenant per user |
| Tenant selection | Inferred exclusively from the authenticated identity in normal SCIM requests |
| Login names | Globally unique domain-qualified usernames, `username@domain` |
| Domains | Globally unique within the deployment; one or more per tenant |
| Identifiers | Server-generated, immutable UUIDs; never reassigned |
| Authorization | Tenant-scoped administration; separate platform administrative privileges |
| Deployment | Single-tenant installations use the same implementation with one ordinary tenant |

### Out of scope for version 1

OAuth 2.0, OIDC, JWTs, SAML, LDAP, session cookies, API keys, federation, social login, MFA, self-registration, password recovery email, app passwords, nested groups, cross-tenant memberships, billing, DNS-based domain verification, SCIM bulk operations, cursor pagination, and asynchronous security events.

Do not implement a dedicated CLI, alternative authentication schemes, a browser login flow, or a token issuer. Do not claim production-grade SCIM conformance for features that have not been implemented and tested.

## 2. Architecture

```text
            Administrative REST client          Consumer
                   |                               |
                   | HTTPS + Basic                 | HTTPS + Basic
                   v                               v
        +--------------------------------------------------+
        | scim-apiserver                                   |
        |                                                  |
        |  SCIM v2 API         Administrative API           |
        |  /Users /Groups /Me  /admin/v1/...                |
        |           |                   |                  |
        |  Authentication middleware + security context    |
        |  Authorization and validation                   |
        |  User / tenant / domain / group services         |
        |  PostgreSQL repositories                         |
        +--------------------------+-----------------------+
                                   |
                              PostgreSQL
```

Deploy the components together in one process and use PostgreSQL for persistence. The server may listen on HTTP behind a reverse proxy or on HTTPS with a configured certificate and key. Clients use HTTPS at the production deployment boundary.

- HTTP adapters decode and validate wire requests, call directory operations, and translate results and errors into HTTP responses. SCIM owns schema paths, extensions, projection, and canonical links. The authentication middleware establishes the request principal.
- The directory service owns lifecycle operations, business rules, operation and attribute authorization, credential preparation, transaction boundaries, and audit orchestration. Its operations use typed directory entities and can be tested without HTTP or PostgreSQL.
- PostgreSQL repositories persist and return typed tenant-scoped directory entities. They execute parameterized filters and enforce tenant predicates. PostgreSQL constraints enforce structural integrity. Flexible User profile values remain in JSONB. Directory queries carry typed fields or profile keys, with SCIM constants and generated link comparisons resolved in the adapter.

Authorize each request with the principal established by Basic authentication. New requests see committed role, account, tenant, and password changes. An already authenticated request can finish with the permissions established at its start.

Prepare User edits and hash the final supplied credential before the write transaction. Profile and password edits update the target user row only if its revision still matches the snapshot. A concurrent update triggers bounded replay. Use the tenant lock for operations that depend on shared state, including username and domain changes, membership changes, and reductions in the active administrator set. Last-administrator checks, database-dependent PATCH validation, writes, and successful audit events share a transaction. Bootstrap prepares the credential before acquiring the advisory lock and checks initialization again inside that transaction.

The service is authoritative for credentials and directory identities. Consumers retrieve identity information through the API.

## 3. Standards

| Specification | Application |
|---|---|
| [RFC 7642](https://www.rfc-editor.org/rfc/rfc7642) | Informational SCIM concepts and requirements |
| [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643) | SCIM resources, JSON schemas, attribute characteristics |
| [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644) | SCIM protocol, request/response semantics, operations, errors |
| [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617) | HTTP Basic authentication |
| [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) | HTTP semantics |
| [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259) | JSON |
| [RFC 7613](https://www.rfc-editor.org/rfc/rfc7613), [RFC 8265](https://www.rfc-editor.org/rfc/rfc8265) | PRECIS string preparation; consult RFC 7644 §5 and the newer profile definitions |
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) | TLS 1.3 |
| [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) | Argon2 password hashing |

Consult published errata and the relevant sections of the standards when implementing. RFCs [9865](https://www.rfc-editor.org/rfc/rfc9865) and [9967](https://www.rfc-editor.org/rfc/rfc9967) add optional pagination and event capabilities; defer them. RFC [9944](https://www.rfc-editor.org/rfc/rfc9944) covers device resources and is not part of this implementation.

RFC 7644 §3.11 defines the optional `/Me` alias, and §6.1 permits tenancy inferred from authentication. Adopt both. Tenant administration and administrative-role assignment are local extensions, not standard SCIM resource types.

## 4. Identity and tenancy model

### 4.1 Entities and invariants

- **Tenant:** administrative and data-isolation boundary. Has an immutable UUID, display name, enabled status, and timestamps.
- **Domain:** a globally unique canonical DNS-style name owned by exactly one tenant. Domain ownership is assigned by a platform administrator, not asserted by a tenant or a public registrant.
- **User:** permanently associated with one tenant and one of that tenant's domains. Has an immutable UUID, a globally unique qualified login, profile attributes, an enabled status, and a password credential.
- **Group:** belongs to one tenant. Contains zero or more direct user members from that tenant. No nested groups in v1.
- **Administrative role:** intrinsic identity-service privilege, distinct from an ordinary directory group. Never grant administrative permissions through an arbitrary group name or a writable SCIM profile field.

```text
Tenant 1 ---- * Domain
Tenant 1 ---- * User
Domain 1 ---- * User
Tenant 1 ---- * Group
Group  * ---- * User   (same tenant only)
```

A tenant's domain is a username namespace, not necessarily an email domain or a separate service hostname. Multiple domains may map to the same tenant. A user with login `alex@example.org` is distinct from a user with login `alex@example.net`, even if both are in the same tenant. An email profile attribute does not grant any authentication or authorization rights.

### 4.2 Login identifiers

Use `local-part@domain` as the SCIM `userName` and as the Basic authentication user ID.

- Require exactly one separating `@`; no colon (Basic user IDs cannot contain it).
- Apply RFC 7644 §5 username preparation and case-insensitive comparison. Canonicalize domain names to lowercase DNS ASCII/IDNA form. Use one shared canonicalization function for lookup, creation, rename and comparisons; never rely on a locale-dependent database collation alone.
- Reject invalid or ambiguous names. Enforce documented length limits.
- The canonical full login is globally unique; enforce this with a PostgreSQL unique constraint.
- A login's domain must be assigned to the user's tenant.
- Usernames may be renamed only within the same tenant and through authorized operations. The user UUID and tenant UUID do not change.
- Single-tenant deployments still use qualified usernames. Do not introduce a special unqualified-login mode initially.

Illustrative directory:

| Tenant | Owned domains | User names |
|---|---|---|
| A | example.org, example.net | alex@example.org, jordan@example.net |
| B | sample.org | alex@sample.org |

The tenant context of every authenticated request is determined from the stored user/binding, not merely from the suffix supplied by the caller. Validate both the user and tenant status.

### 4.3 Platform administration

Maintain one reserved, internal system tenant with an exclusive administrative login namespace (for example, `identity.invalid`). It contains platform operator accounts and is not an ordinary customer tenant. Operators are still authenticated by the same Basic middleware and password store. Reserve its domain and prohibit ordinary tenant/domain operations against it.

An operator is not automatically a member of any ordinary tenant. Do not silently give platform operators cross-tenant visibility through ordinary SCIM endpoints. Cross-tenant lifecycle operations use the explicit, privileged administrative API in §8.

## 5. Authentication and security context

Every SCIM and administrative request requires HTTP Basic authentication, including discovery. Authentication uses the Authorization header and the stored account. The listener protocol and forwarding headers play no role in identity or authorization. Production deployments must protect Basic credentials with TLS at the client-facing boundary and restrict access to the backend.

On every request:

1. Parse and validate a single `Authorization: Basic <base64>` header according to RFC 7617. Reject malformed inputs, duplicate authorization headers, and empty credentials. Do not accept credentials in query strings or request URLs.
2. Canonicalize the user ID and apply the applicable PRECIS password preparation. Look up the corresponding account by canonical login.
3. Verify the submitted password against its stored Argon2id hash. For unknown accounts, use a dummy hash verification so inexpensive negative lookups do not trivially enumerate users.
4. Confirm the account and its tenant are active. Apply the same external error for wrong passwords, missing users, and disabled accounts or tenants.
5. Construct an immutable request-scoped security context:

```go
type Principal struct {
    UserID        uuid.UUID
    TenantID      uuid.UUID
    UserName      string
    TenantAdmin   bool
    PlatformAdmin bool
}
```

6. Authorize the requested operation before reading or mutating protected data. Repository queries must use the trusted tenant ID from the context, not a user-controlled tenant field or HTTP header.

For missing or invalid credentials return `401 Unauthorized` and a challenge:

```http
WWW-Authenticate: Basic realm="Identity", charset="UTF-8"
```

For an authenticated caller lacking privileges return `403 Forbidden`. Resources belonging to another tenant must appear nonexistent (`404`) to an ordinary tenant caller. If the database is unavailable or credential verification cannot be performed due to an internal failure, fail closed with a suitable 5xx response; do not present an outage as an invalid password.

All requests are independently authenticated; do not introduce cookies, login endpoints, bearer tokens or authentication-success caching in v1. No client-supplied tenant context may override an authenticated account's tenant.

### 5.1 Passwords

- Use Argon2id with a unique cryptographically random salt of at least 16 bytes per credential; store a self-describing PHC-style hash string containing algorithm parameters. Use the recommended 64 MiB, three-pass, four-lane profile in RFC 9106 as a starting point; benchmark on deployment hardware and bound concurrent password checks to prevent memory exhaustion.
- Support at least 64-character passwords. Initial policy: minimum 15 characters for password-only authentication; configurable maximum (default 1024 UTF-8 bytes after preparation), with documented character/byte checks. No silent truncation; no arbitrary composition requirements. Do not impose periodic rotations.
- Prepare and verify passwords consistently; no casual case conversion or trimming of passwords.
- Password update, disablement, deletion and tenant suspension take effect on subsequent authentication requests. Do not expose hashes, salts, or plaintext through any API, deployment output, audit log, SQL error, or diagnostic. A password is never readable through SCIM.
- Rehash credentials on successful authentication when stored parameters are behind the configured policy, using a conditional update to avoid overwriting a concurrent password change.
- Apply authentication rate limiting at the reverse proxy, ingress, or API gateway. The server bounds concurrent Argon2id work and caps total in-flight Argon2id memory at 512 MiB. Admission capacity exhaustion can return `429` with `Retry-After`. Bound request and header sizes separately.

## 6. SCIM 2.0 API contract

Base URL: `https://identity.example.com/v2` (illustrative; configurable public base URL).

The service mounts SCIM endpoints directly under `/v2`, with no mandatory `/scim` prefix. RFC 7644 §§1.3 and 3.13 allow deployment-specific path prefixes and place the version segment immediately before the resource endpoint. An ingress may expose a prefixed public path (for example, `/scim/v2`) and strip the prefix when forwarding requests. Configure the externally visible SCIM base URL independently from the listener so Location, meta.location and `$ref` include the public scheme and prefix. The service ignores forwarding headers.

All tenants use that same base URL. Do not use tenant prefixes, tenant headers, tenant-specific hostnames or a tenant parameter on ordinary SCIM endpoints.

### 6.1 Endpoints

| HTTP method | Path | Behavior |
|---|---|---|
| GET | `/Me` | Retrieve the authenticated user's resource |
| GET, POST | `/Users` | List/search or create users within the caller's tenant |
| GET, PUT, PATCH, DELETE | `/Users/{id}` | Read, replace, modify or delete a tenant user |
| GET, POST | `/Groups` | List/search or create tenant groups |
| GET, PUT, PATCH, DELETE | `/Groups/{id}` | Read, replace, modify or delete a tenant group |
| POST | `/Users/.search`, `/Groups/.search`, `/.search` | Search the authorized resource sets using a SCIM SearchRequest |
| GET | `/ServiceProviderConfig` | Advertise actual capabilities |
| GET | `/ResourceTypes`, `/ResourceTypes/{id}` | Resource type discovery |
| GET | `/Schemas`, `/Schemas/{id}` | Schema and extension discovery |

Treat the API as case-sensitive for documented resource paths; accept SCIM case-insensitivity for attribute names and comparison where the schemas prescribe it. Return `application/scim+json` for SCIM JSON bodies, including errors. Support standard content negotiation and reject unsupported input media types. Return standard method-not-allowed responses with `Allow`.

### 6.2 Users

Implement RFC 7643 core User characteristics, including:

- `schemas`, `id`, `meta`, `externalId`
- `userName` (required)
- `active`, `displayName`, `name`
- `emails` and other core optional profile attributes
- `password` (write-only, never returned)
- `groups` (read-only; derived from group membership)

Implement the core schema with schema-driven validation of attribute types, mutability, required fields, case comparison and return characteristics. Preserve supported optional profile attributes without inventing semantics for them. Profile values such as `roles`, `entitlements`, emails and addresses do **not** determine service authorization or sign-in aliases. An absent `active` at creation defaults to true. Account creation requires a valid password for an account intended to authenticate immediately. Do not create a passwordless authentication path; optionally accept an inactive account without a password and require setting a password before activation.

The implementation may store flexible profile fields as JSONB, but identifiers, tenant association, status and credentials are authoritative typed columns. Do not store an incoming User JSON blob verbatim. Validate each candidate on create, replace and PATCH. The stored User profile is limited to 64 KiB as serialized JSON, with up to 100 values per writable multi-valued profile attribute. Individual profile strings and external IDs are limited to 4,096 UTF-8 bytes. Login, password, and display name policies retain their specific limits. Group membership is limited to 10,000 distinct User IDs in a candidate. Derived User group references are computed from stored membership.

### 6.3 Tenant extension

The core User schema does not include a tenant ID. Define a custom extension with a stable URI under a project-controlled namespace. The example namespace below is illustrative; choose and freeze one actual URI before release, and configure the final value consistently in the schema and tests.

```json
{
  "schemas": [
    "urn:ietf:params:scim:schemas:core:2.0:User",
    "urn:example:identity:scim:extension:tenant:1.0:User"
  ],
  "id": "0dccb898-bcf1-4db5-a92c-02399f53db5c",
  "userName": "alex@example.org",
  "displayName": "Alex Example",
  "active": true,
  "urn:example:identity:scim:extension:tenant:1.0:User": {
    "tenantId": "5a6769e1-f0db-40c6-901b-b452598d8654"
  },
  "meta": {
    "resourceType": "User",
    "location": "https://identity.example.com/v2/Users/0dccb898-bcf1-4db5-a92c-02399f53db5c",
    "created": "2026-12-01T18:00:00Z",
    "lastModified": "2026-12-01T18:00:00Z"
  }
}
```

`tenantId`: string, single-valued, present in every User response, readOnly, returned always, uniqueness none, canonical lowercase UUID. Generated exclusively from the stored tenant relationship. Register the extension in `/Schemas` and `/ResourceTypes`; the extension is optional for client input because it is assigned by the service, and always emitted in User responses. Apply SCIM rules for supplied read-only fields; in no case may client input affect tenancy. Administrative roles remain server-side, not part of this extension.

### 6.4 Authenticated identity: /Me

A consumer can authenticate an account and obtain its stable identity in a single request:

```http
GET /v2/Me HTTP/1.1
Host: identity.example.com
Authorization: Basic <base64-encoded-user-id-and-password>
Accept: application/scim+json
```

Successful response: `200 OK`, with the SCIM User representation including immutable `id`, `userName`, `active`, tenant extension and `meta.location` as above. Return the canonical User resource URL in the `Location` header, as specified by RFC 7644 §3.11. Set `Cache-Control: no-store`. Respond directly rather than redirecting. No password or credential material is returned.

Allow the caller to update their own password using the authorized SCIM resource's PATCH method (including the `/Me` alias); allow authorized self-profile changes through the same alias. Deny disallowed operations, including self-deletion and changes to account status, tenant, role or username by ordinary callers. Support `/Me` alias behavior for authorized operations rather than inventing an authentication-specific endpoint.

A relying service should treat `id` and the tenant extension as identifiers, not derive trust from an email address or mutable login name. Authenticate subsequent requests in the same way and never store the forwarded password unnecessarily.

### 6.5 Groups

Implement SCIM Group with `displayName`, `members`, `externalId`, `id`, `schemas`, and `meta`. Members are direct users only:

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
  "displayName": "Engineering",
  "members": [
    {"value": "0dccb898-bcf1-4db5-a92c-02399f53db5c", "type": "User"}
  ]
}
```

Derive canonical `$ref` values from local resource IDs; do not make outbound requests to a supplied reference URL. Validate every member and tenant in the same transaction. Deduplicate member IDs. Reject cross-tenant and nested group membership. Changes are reflected in the User's read-only `groups` attribute.

### 6.6 CRUD, filtering and discovery

- POST creates a resource, returns `201 Created` with the resource and `Location`.
- GET returns the authorized resource or a SCIM `ListResponse` for searches and lists.
- PUT replaces an existing resource according to RFC 7644 §3.5.1; it must not create an ID. Preserve a credential and account activation state when password or active is omitted. Treat absent ordinary optional profile fields as cleared unless the schema supplies a documented default. Apply required, immutable, read-only, write-only and attribute omission rules.
- PATCH uses the SCIM PatchOp schema and add/remove/replace operations, including applicable value-filter paths. Do not use JSON Patch or JSON Merge Patch. Validate each operation in order, including application invariants and resource size. A pathless operation can supply several attributes in one candidate. Validate every proposed password against policy and hash only the final supplied password. Commit the complete change atomically. Return the updated resource unless an authorized no-content response is specified.
- DELETE removes a resource and returns `204 No Content`. Deleted IDs never become valid for another user. Remove membership records transactionally; preserve secret-free audit history.
- Support RFC 7644 index-based pagination using startIndex (1-based), count, totalResults and itemsPerPage. Default count 100, maximum 200; a count of zero requests only the total. Use deterministic ordering with a UUID tie-breaker. Scope filtering and totals to the caller's authorized data.
- Support SCIM filter grammar for the defined attribute types and supported fields, including logical operators, presence, equality, comparison, substring matching and multi-valued value paths as applicable. Parse into a bounded AST, validate schema paths, translate to parameterized directory filters, and reject invalid or unsupported expressions with SCIM invalidFilter. An absent or empty multi-valued attribute provides zero elements. A value-path expression must match an actual element, including when it contains negation. A missing scalar remains unassigned and supports null and presence comparisons. Do not concatenate caller strings into SQL.
- Support include/exclude attribute projection per SCIM return characteristics. Never expose password, even when explicitly requested.
- Defer sort support and ETags initially; advertise them as unsupported. If introduced later, implement the complete semantics and conditional requests before advertising support.
- Use `/ServiceProviderConfig` to advertise HTTP Basic only (`httpbasic`), changePassword, filter and patch support; bulk, sort, and etag unsupported; include schema-mandated fields such as filter.maxResults (200). Do not advertise unimplemented schemas or optional capabilities. Expose supported schema fields and Group limitations through discovery and documentation.

Example PATCH:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    {"op": "replace", "path": "active", "value": false}
  ]
}
```

Example SCIM error:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
  "status": "409",
  "scimType": "uniqueness",
  "detail": "The requested username is unavailable."
}
```

Use the status and scimType from RFC 7644 §3.12 where applicable, including invalidSyntax, invalidFilter, invalidPath, invalidValue, mutability, uniqueness, noTarget, invalidVers and tooMany. Do not return raw SQL errors, account existence from failed authentication, or identifiers from other tenants.

## 7. Authorization

| Operation | Ordinary user | Tenant administrator | Platform operator |
|---|---|---|---|
| GET own User or /Me | Yes | Yes | Own account |
| Modify own allowed profile attributes/password | Yes | Yes | Own account |
| List/search tenant users and groups | No | Yes | No ordinary tenant through SCIM |
| Create/update/delete tenant users | No | Yes | No ordinary tenant through SCIM |
| Modify group memberships | No | Yes | No ordinary tenant through SCIM |
| Promote/demote tenant administrators | No | Yes, dedicated admin route | Recovery operations only |
| List own tenant's domains | No | Yes | Explicit platform API |
| Assign domains and create/suspend/delete tenants | No | No | Yes |

All collection operations and discovery results respect authorization. Ordinary callers' direct access to a same-tenant unrelated resource may be denied; cross-tenant IDs always appear absent.

Additional invariants:

- Administrative roles are independent of editable SCIM attributes and directory groups. Do not treat `roles`, group display names or a presented tenant ID as privileges.
- Ordinary users can update only an explicit allowlist of their own profile fields and password; reject forbidden changes atomically; allow an unchanged required userName or unchanged existing active value in a self-update, so round-trip PUT remains possible. Tenant administrators may manage user names within their tenant's domains and reset credentials.
- Prevent disabling, deleting or demoting the final active tenant administrator; guard checks with locks so concurrent mutations cannot both succeed. Apply an equivalent safeguard to the last active platform operator.
- A tenant administrator cannot grant platform privileges, move accounts between tenants, claim arbitrary domains, or mutate another tenant. A platform operator must explicitly target a tenant through the platform API.
- Deactivate the whole tenant by changing its active flag; do not rewrite each user. Reactivation restores access only for individually active users.

## 8. Administrative API (non-SCIM)

SCIM does not standardize tenant provisioning, domain ownership or administrative roles. Provide a small JSON API for those operations, using the same Basic authentication middleware. Keep it distinct from the SCIM namespace.

### Platform operator endpoints

| Method | Path | Meaning |
|---|---|---|
| GET, POST | `/admin/v1/tenants` | List or provision ordinary tenants |
| GET, PATCH, DELETE | `/admin/v1/tenants/{id}` | Inspect, rename, suspend/reactivate or delete a tenant |
| GET, POST | `/admin/v1/tenants/{id}/domains` | List/assign domains to the explicit target tenant |
| DELETE | `/admin/v1/tenants/{id}/domains/{domainId}` | Remove an unused domain |
| POST | `/admin/v1/tenants/{id}/recovery-admins` | Create a new tenant administrator for account recovery |

These explicit target IDs are only for the platform control plane, not an alternate tenant selection mechanism for SCIM calls.

Create a tenant, its first assigned domain, and its first administrator in one transaction. Example:

```json
{
  "name": "Example Organization",
  "domain": "example.org",
  "administrator": {
    "userName": "admin@example.org",
    "displayName": "Tenant Administrator",
    "password": "<supplied securely>"
  }
}
```

Never return the submitted password. Use 201 with the generated tenant, domain and user identifiers. Reject duplicate or reserved domains. In v1, domain assignment and deletion are platform-operator controlled; tenant administrators cannot claim public namespaces without verification. Defer self-service domain registration.

Tenant deletion is explicit, destructive, and allowed only after suspension. Use a transaction to remove the tenant's users, credentials, groups, memberships and domains; audit the operation. Prevent deletion of the system tenant. Domain deletion fails if the domain remains in use or is the tenant's final domain. There is no tenant migration or domain reassignment operation in v1.

### Tenant administrator endpoints

| Method | Path | Meaning |
|---|---|---|
| GET | `/admin/v1/domains` | List domains assigned to the caller's own tenant |
| GET | `/admin/v1/tenant-admins` | List administrative user IDs in the caller's tenant |
| PUT, DELETE | `/admin/v1/tenant-admins/{userId}` | Grant or revoke the tenant-admin role |

Infer the target tenant from authentication. Use standard JSON administrative error bodies, distinct from SCIM errors, with HTTP status codes and a safe error message. Record successful and failed privileged actions in the audit log.

## 9. PostgreSQL model

Use versioned migrations. The model below defines the minimum logical schema, not exact SQL syntax.

| Table | Columns and constraints |
|---|---|
| tenants | id UUID PK; name; active; kind (ordinary/system); created_at, updated_at |
| domains | id UUID PK; tenant_id FK; canonical_name UNIQUE; created_at; UNIQUE(tenant_id,id) |
| users | id UUID PK; tenant_id FK; domain_id; canonical_username UNIQUE; user_name; active; password_hash; tenant_admin; platform_admin; external_id; profile JSONB; created_at, updated_at; UNIQUE(tenant_id,id) |
| groups | id UUID PK; tenant_id FK; display_name; external_id; created_at, updated_at; UNIQUE(tenant_id,id) |
| group_members | tenant_id; group_id; user_id; PK(tenant_id,group_id,user_id) |
| audit_events | id UUID PK; occurred_at; actor_user_id; tenant_id; action; target_type; target_id; outcome; request_id; sanitized metadata |

Constraints:

- Composite FK (tenant_id,domain_id) -> domains(tenant_id,id); analogous composite FKs on group members to groups and users.
- Enforce username/domain matching in the service and database where feasible; update login and domain together.
- Password hash is nullable only for an explicitly inactive user. A tenant may be suspended while users remain individually active.
- User IDs are non-reassignable; generate UUIDs using an appropriate cryptographic random generator. Delete does not recycle IDs. Scope external IDs to tenant and provisioning source if enforced; do not assume externalId is globally unique or use it as principal identity.
- Keep authoritative fields out of flexible JSONB; construct outbound User resources from typed columns plus validated profile fields and derived relationships.
- Permit platform_admin only in the reserved system tenant, enforced in the write path and tested. Never expose database column names or password hashes in generic serialization.
- Index all tenant-scoped lookup and membership paths; unique indexes are the authority against concurrent duplicate creation. Use parameterized queries and explicit transactions.
- Enforce tenant predicates at repository boundaries. For defense in depth, consider PostgreSQL row-level security only if connection pooling, request-local settings, migrations, and platform operations can be tested rigorously; do not rely on RLS alone.
- Keep audit event identifiers even after directory deletion without cascading deletion of audit history. Apply a configurable retention policy and prevent sensitive profile data from entering audit records.

Do not allow a normal resource repository method to accept an optional tenant scope or silently operate globally. Keep privileged cross-tenant methods visibly separate. Use database constraints in addition to service-side checks to prevent cross-tenant references.

## 10. Operations and deployment

- Use an HTTP server with explicit read-header, read, write and idle timeouts, graceful shutdown and bounded requests. An absent certificate and key configure HTTP. A complete, valid certificate pair configures TLS 1.2 and 1.3. Reject incomplete or invalid TLS configuration during startup.
- In production, terminate TLS at the deployment boundary and apply rate limiting there. Restrict backend access to the trusted proxy or gateway. HTTP upstream traffic must stay on a protected network that keeps credentials confidential. Native TLS also supports verified HTTPS upstream connections. The single-service deployment includes no proxy dependency.
- Configure the listen address, public SCIM base URL, PostgreSQL secret, TLS settings and password hash policy through the environment. Keep database pool and statement timeouts bounded. Fail startup on invalid configuration or an unmigrated database.
- Use a least-privilege runtime PostgreSQL account, separate migration/bootstrap privileges. Support backup/restore and document restoration of identity UUIDs and credentials. Use secure secret injection and restrict database/network access.
- Use structured logs, request IDs, latency/outcome metrics, and audit records for account/domain/tenant mutations, role changes and authentication outcomes. Redact authorization headers, request bodies containing credentials, passwords, hashes and sensitive attributes. Avoid user or tenant identifiers as unbounded metrics labels.
- Require Basic for all application HTTP endpoints. Use non-HTTP process or TCP probes for liveness; use a local authenticated or database readiness check rather than opening an unauthenticated data endpoint.
- No caching of authenticated responses by intermediaries; apply `Cache-Control: no-store` to sensitive responses. Do not forward Basic credentials through redirects or to user-controlled URLs.

### Administration and initial bootstrap

All routine administration is performed through the documented REST APIs using HTTPS and Basic authentication. The APIs cover tenant and domain lifecycle, user and group management, current identity, administrator assignments, and recovery administrator creation. Platform operations require platform credentials; tenant-scoped SCIM operations require the appropriate tenant credentials. No dedicated CLI is required.

On first deployment, the service initializes the reserved system tenant, reserved domain, and first platform operator using securely supplied deployment configuration and credentials (for example, a mounted secret). Perform initialization in a transaction with concurrency protection. Fail closed if an uninitialized database lacks valid bootstrap configuration. Initialization must be idempotent and must never reset existing credentials on a restart or repeated deployment. Do not expose an unauthenticated bootstrap HTTP endpoint.

Document an access-controlled, out-of-band recovery procedure for lost platform operator credentials using the deployment environment. Initial bootstrap and emergency recovery do not require a separate executable. Never put bootstrap or recovery passwords in ordinary command-line arguments, logs, or shell history.

## 11. Suggested code organization

```text
cmd/scim-apiserver/        server entry point
internal/authn/            Basic parsing, password verification, principal
internal/scim/             HTTP handlers, SCIM schemas, filter/PATCH semantics
internal/admin/            non-SCIM handlers
internal/server/           production HTTP handler and middleware assembly
internal/directory/        directory operations, authorization, transactions
internal/store/postgres/   migrations and repositories
internal/audit/            audit logging
internal/config/           validated deployment configuration
migrations/
test/integration/
docs/
```

Use idiomatic Go, context-aware database calls, small interfaces at real boundaries, testable services, and no speculative provider framework. Prefer the standard library for HTTP and JSON and well-maintained dependencies for PostgreSQL, UUIDs, PRECIS and Argon2id. Pin dependencies through the module files. No special framework is required.

SCIM and administrative endpoints register methods and paths with `net/http.ServeMux`. Each registration selects an operation handler and its request format. The mux dispatches methods, supports `HEAD` on `GET` routes, and computes `Allow`. The adapters serialize routing errors in the API's JSON format. Production and PostgreSQL integration tests use the same HTTP handler assembly. The process binds its listener before reporting startup and drains in-flight requests on shutdown.

## 12. Implementation milestones and acceptance criteria

### M1 — Database and authentication foundation

- Versioned migrations; constraints; test PostgreSQL deployment.
- Initialize the system operator securely at deployment; atomically provision the first ordinary tenant, domain and administrator through the administrative API.
- Basic middleware and immutable principal context; successful and invalid credential paths.
- Integration tests: missing/malformed credentials and challenges; unknown account and wrong password; account/tenant inactive; wrong tenant domain, password capacity exhaustion, and fail-closed database outages.

### M2 — SCIM User and /Me

- User create/read/replace/PATCH/delete; SCIM schemas/resource types/config; reserved profile fields; filter/parser and pagination.
- GET /Me responds with the correct user UUID, tenant UUID and canonical Location, over Basic, without leaking credentials.
- Integration tests: distinct tenants at the same URL; duplicate canonical usernames handling; case preparation; password updates immediately invalidate the old password for subsequent requests; write-only credential behavior; correct SCIM errors; atomic failed PATCH; pagination boundaries; schema-consistent projection and mutability.
- Negative tests: tenant ID cannot be overridden by path, body, filter, query, headers, or spoofed username domain; ordinary caller cannot enumerate other users or promote themselves; cross-tenant valid UUIDs return 404.

### M3 — Group operations and authorization

- Group CRUD; membership management; derived User.groups.
- Dedicated role-management endpoints; last-administrator protection; tenant/domain lifecycle, recovery and audit.
- Integration tests: attempted cross-tenant membership insertion fails at both API and database constraint boundaries; no nested groups; direct membership appears on User; user deletion removes memberships; unauthorized edits fail atomically; privileged role escalation fails; concurrent attempts to remove the last active admin cannot both succeed.

### M4 — Operational hardening

- Native HTTP and optional HTTPS, credential-work admission controls, request and log redaction, REST examples, container builds, and local PostgreSQL integration tests.
- Verify target RFC requirements and applicable errata, including optional-feature capability declarations. Test native /v2 routing and ingress-mounted prefixes, including canonical Location, meta.location and $ref URLs. Test against at least one independent SCIM client or a protocol conformance harness where feasible with Basic support.
- Document service startup, migrations, bootstrap, tenant management, SCIM examples, supported features and interoperability limits. Include reproducible tests, build and static analysis commands, and Docker Compose examples for both listeners. CI runs on pull requests and pushes to main and requires PostgreSQL integration tests to execute.

### Release gate

Do not call v1 complete until:

1. A clean installation produces a working operator and ordinary tenant without modifying SQL by hand.
2. Two tenants can deploy users with identical local name portions under different domains while using exactly the same SCIM URLs.
3. An independently authenticated consumer can call /Me and reliably obtain the immutable user and tenant IDs.
4. Tenant administrators cannot read, create, modify, delete or refer to resources across tenants, and ordinary users cannot elevate privileges.
5. Advertised SCIM operations behave as specified; disabled or deleted identities cannot authenticate; there are no credential leaks in responses or logs.
6. Backup/restore preserves IDs, tenant associations and credentials, and the system can be upgraded with documented migrations.

## 13. Deliberately deferred design work

Revisit only when a real requirement appears: support for additional identity protocols, app-specific credentials, guests or multi-tenant memberships, verified self-service domains, delegated service accounts, event-driven provisioning, advanced administrative policies, and higher-scale authentication. Preserve the current stable UUID and tenant contract when extending the implementation.

# Implementation progress

## M1 — Database and authentication foundation

Verified against PostgreSQL 17.12 with the race detector, plus `go build ./...` and `go vet ./...`.

- The executable checks migration versions and file checksums at startup. The same executable can apply migrations using a separately privileged deployment identity.
- Bootstrap uses the fixed `identity.invalid` namespace and a mounted JSON secret. A PostgreSQL transaction advisory lock serializes initialization. The bootstrap secret is read only if the system tenant needs to be initialized.
- Ordinary tenant provisioning creates the tenant, its first domain, its administrator and the success audit event in one transaction. Composite foreign keys protect domain ownership, the login suffix and group membership at the database boundary.
- Authentication uses a shared PRECIS and IDNA login preparation path. Passwords use the PRECIS OpaqueString profile and Argon2id. Authentication failures share the same external error.

## M2 — SCIM Users and /Me

Verified with the race detector against PostgreSQL, plus build and vet.

- The stable tenant extension URI is `https://github.com/Bpoe/scim-apiserver/scim/schemas/extension/tenant/1.0/User`. The server generates its value from the stored tenant ID. Discovery URL-encodes schema IDs when placing them in a path segment.
- The User schema drives validation, attribute selection and filter-path resolution. Create and replace ignore supplied read-only attributes. Dedicated role flags never enter SCIM documents. A self-replacement preserves omitted administrator-managed attributes.
- Usernames are returned in canonical form. Inactive users can be provisioned without a credential and need one before activation.
- Filters use a bounded parser and parameterized PostgreSQL expressions. A list reads its count and page from one transaction snapshot and orders by UUID. User profile and password updates use the target row revision. Tenant-level coordination protects the final active administrator.

## M3 — Groups, authorization and administration

Verified with the race detector against PostgreSQL, plus build and vet.

- Group references are generated from scoped member IDs and the configured base URL. Membership changes and derived timestamps are transactional. No request is made to a submitted reference.
- Root search paginates Users and Groups from the same tenant snapshot. Resource-specific schema qualifiers disambiguate shared attribute names.
- Administrator revocation and deactivation, user deletion, domain changes, and group writes coordinate on the tenant row. The concurrency test combines a role revocation with user deactivation and verifies that one active administrator remains.
- Ordinary tenant deletion requires suspension. Audit events store server-generated request IDs, action names, outcomes and directory IDs and survive directory deletion.

## M4 — Operational hardening and release verification

The final build used Go 1.26.11 and PostgreSQL 17.12. It passed the race-enabled unit and integration suite, `go build ./...`, `go vet ./...`, `go mod verify`, the Compose build and clean startup, and the independent Python standard-library HTTPS harness. The Go vulnerability scan reported zero reachable findings. The toolchain and dependency pins were updated in response to the initial scan. [Go vulnerability scanning](https://go.dev/doc/security/vuln/)

- The Compose example uses separate bootstrap/migration and runtime database credentials. The application runs as a non-root user on a read-only container filesystem. A database-backed readiness command uses the runtime connection.
- The HTTPS installation was exercised with TLS 1.2 and TLS 1.3. Canonical URLs use configuration supplied by the deployment.
- Request logs emit IDs, status and latency. Audit events use fixed action names and scoped directory IDs. The tests exercised malformed and oversized requests, checked PostgreSQL and application logs for credential material, and verified audit retention and out-of-band operator recovery.
- The SCIM RFC review covered authenticated tenancy, media and projection, PATCH behavior and discovery. Group `displayName` is required, resource type schema extensions are arrays, schema discovery emits the appropriate schema identifier and errors carry the actual HTTP status. [RFC 7643 errata](https://errata.rfc-editor.org/search/?rfc_number=7643) and [RFC 7644 errata](https://errata.rfc-editor.org/search/?rfc_number=7644)

### Release acceptance

| Criterion in DESIGN.md | Verification |
| --- | --- |
| Clean installation creates a working operator and ordinary tenant | On a fresh Compose volume, deployment commands applied migrations and initialized the operator. The HTTPS harness used that account to provision two ordinary tenants through REST. |
| Two tenants can use the same local login name at identical SCIM URLs | PostgreSQL integration and the HTTPS harness created `alex` under different domains at the same `/v2/Users` endpoint. |
| A consumer can independently authenticate and obtain stable IDs | The harness called `/v2/Me` with each consumer's credentials and compared both IDs with the provisioned UUIDs. Go tests also checked canonical Location and the configured ingress prefix. |
| Tenant isolation and privilege boundaries hold | Integration tests covered cross-tenant User and Group operations, attempted membership at the API and database boundaries, spoofed tenant context, role escalation, and concurrent last-administrator changes. |
| Advertised behavior works, disabled or deleted users fail authentication, and credentials stay out of responses and logs | User and Group CRUD, search, projection, capabilities, password rotation, activation, suspension and deletion passed. The integration suite and the independent harness checked response redaction and container logs were checked separately. |
| Backup/restore preserves identities and credentials and migrations support upgrades | The integration suite restored a real PostgreSQL archive into an empty database, verified existing operator and consumer authentication and compared original UUIDs. A separate test migrated an initialized version 001 database to version 002 and verified preserved identities and credentials. |

See [operations](OPERATIONS.md) for verification commands and [API examples](API.md) for client configuration and interoperability limits.

## Code review refinements

- The directory service now owns lifecycle policy, application authorization, mutation transactions, credential preparation, and audit outcomes. HTTP adapters serialize typed results. PostgreSQL returns typed entities and evaluates scoped filters without SCIM schema URIs or public URLs. Migrations and the database schema are unchanged.
- User and Group edits build candidates outside the transaction. The service validates each operation and hashes only the final supplied password. A User update checks the target row revision in its update statement. A changed revision triggers bounded replay. Password and profile edits take no tenant lock. Shared invariants retain transaction locks for operations such as membership changes and administrator removal.
- Authorization uses the principal established at the start of each request. PostgreSQL regressions verified that a password update succeeds while another transaction holds the tenant row lock, an in-flight request can finish after an administrator is revoked, and a fresh request sees the revocation.
- A User profile is limited to 64 KiB serialized, 4,096 UTF-8 bytes per profile string or external ID, and 100 values per writable profile collection. Groups support up to 10,000 distinct members. POST, PUT and every PATCH candidate share the same limits. SQL value paths use real collection elements and preserve scalar null and presence semantics.
- The default listener uses HTTP. Native HTTPS is enabled by a certificate and key. Production deployments supply TLS and rate limiting at the boundary. The service retains bounded Argon2id admission, request sizes, and connection and statement timeouts.
- Domain unit tests run without HTTP or PostgreSQL. The PostgreSQL suite covers collection filters, atomic PATCH, tenant isolation, concurrent authorization and last-administrator protection. The independent protocol harness runs with both Compose listener modes. GitHub Actions runs formatting, build, vet, race-enabled tests with a required database, vulnerability scanning, and the container build and protocol checks.

## HTTP routing and lifecycle

- SCIM and administrative paths are registered in each adapter's `routes.go` using the standard library. Handlers read wildcard parameters through `Request.PathValue`, including discovery schema IDs containing escaped slashes. Method-qualified patterns let the mux handle dispatch and compute `Allow`, including automatic `HEAD` support on `GET` routes. The adapters format routing errors as JSON. Basic authentication runs before routing. [REST Servers in Go, Part 1](https://eli.thegreenplace.net/2021/rest-servers-in-go-part-1-standard-library/)
- The executable and PostgreSQL fixtures share the production handler with its request IDs, logging and authentication middleware. The executable binds before logging startup and uses a caller context to trigger graceful shutdown. Tests cover routing and request ID propagation as well as completing an active HTTP request during shutdown. [How I write HTTP services in Go after 13 years](https://grafana.com/blog/how-i-write-http-services-in-go-after-13-years/)
- Each administrative route calls its own handler. SCIM registrations select replacement and patch handlers and bind the query or body parser for search. Authorization and audit handling remain shared, and a SCIM edit decodes its body after authorization and reuses the decoded instructions on a retry.

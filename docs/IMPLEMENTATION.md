# Implementation progress

## M1 — Database and authentication foundation

Verified against PostgreSQL 17.12 with the race detector, plus `go build ./...` and `go vet ./...`.

- The executable checks migration versions and file checksums at startup. The same executable can apply migrations using a separately privileged deployment identity.
- Bootstrap uses the fixed `identity.invalid` namespace and a mounted JSON secret. A PostgreSQL transaction advisory lock serializes initialization. The bootstrap secret is read only if the system tenant needs to be initialized.
- Ordinary tenant provisioning creates the tenant, its first domain, its administrator and the success audit event in one transaction. Composite foreign keys protect domain ownership, the login suffix and group membership at the database boundary.
- Authentication uses a shared PRECIS and IDNA login preparation path. Passwords use the PRECIS OpaqueString profile and Argon2id. A bounded in-process limiter uses canonical account and transport peer address. Authentication failures share the same external error.

## M2 — SCIM Users and /Me

Verified with the race detector against PostgreSQL, plus build and vet.

- The stable tenant extension URI is `https://github.com/Bpoe/scim-apiserver/scim/schemas/extension/tenant/1.0/User`. The server generates its value from the stored tenant ID. Discovery URL-encodes schema IDs when placing them in a path segment.
- The User schema drives validation, attribute selection and filter-path resolution. Create and replace ignore supplied read-only attributes. Dedicated role flags never enter SCIM documents. A self-replacement preserves omitted administrator-managed attributes.
- Usernames are returned in canonical form. Inactive users can be provisioned without a credential and need one before activation.
- Filters use a bounded parser and parameterized PostgreSQL expressions. A list reads its count and page from one transaction snapshot and orders by UUID. User writes serialize on the owning tenant row, which also protects the final active administrator.

## M3 — Groups, authorization and administration

Verified with the race detector against PostgreSQL, plus build and vet.

- Group references are generated from scoped member IDs and the configured base URL. Membership changes and derived timestamps are transactional. No request is made to a submitted reference.
- Root search paginates Users and Groups from the same tenant snapshot. Resource-specific schema qualifiers disambiguate shared attribute names.
- Role changes, user deletion or deactivation, domain changes and group writes serialize on the tenant row. The concurrency test combines a role revocation with user deactivation and verifies that one active administrator remains.
- Ordinary tenant deletion requires suspension. Audit events store server-generated request IDs, action names, outcomes and directory IDs and survive directory deletion.

## M4 — Operational hardening and release verification

The final build used Go 1.26.11 and PostgreSQL 17.12. It passed the race-enabled unit and integration suite, `go build ./...`, `go vet ./...`, `go mod verify`, the Compose build and clean startup, and the independent Python standard-library HTTPS harness. The Go vulnerability scan reported zero reachable findings. The toolchain and dependency pins were updated in response to the initial scan. [Go vulnerability scanning](https://go.dev/doc/security/vuln/)

- The Compose example uses separate bootstrap/migration and runtime database credentials. The application runs as a non-root user on a read-only container filesystem. A database-backed readiness command uses the runtime connection.
- The service enforces HTTPS and deliberately ignores forwarding headers. TLS 1.3, TLS 1.2 and prefix stripping with verified upstream TLS were exercised. Canonical URLs use configuration supplied by the deployment.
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

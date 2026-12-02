# scim-apiserver

SCIM API Server is a standalone, PostgreSQL-backed directory for provisioning users and groups and authenticating callers. Every API endpoint requires Basic authentication. Production deployments protect credentials with TLS at the deployment boundary and apply rate limiting there. The server supports HTTP on a protected backend and optional native HTTPS. SCIM requests use the tenant of the authenticated account.

- [Quick start and operations](docs/OPERATIONS.md)
- [Administrative and SCIM API examples](docs/API.md)
- [Design specification](docs/DESIGN.md)
- [Implementation and verification record](docs/IMPLEMENTATION.md)

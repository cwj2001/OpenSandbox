# OpenSandbox Workspace Publisher

Pod-local Fast Sandbox Actions v2 sidecar publishing authorized PVC subdirectories into native Firecracker microVMs over slot-scoped NFSv4.1 with exact-owner `execd workspace-init` handshakes.

- Quick start: `cd components/workspace-publisher && make test-race && make build`
- Endpoints: `GET /healthz`, `GET /_fastlet/v2/actions/status`, `POST /_fastlet/v2/actions`, `GET /_fastlet/v2/owners/<uid>`

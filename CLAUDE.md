# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this project is

Kube-VDI is a self-service portal for provisioning isolated virtual desktop environments (VDI) in a Kubernetes cluster. Users can create/start/stop KubeVirt-backed VMs (Selkies desktops), build custom container images via Kaniko, run batch GPU jobs, and manage user secrets. The backend connects to Kubernetes via `client-go` dynamic client; when no kubeconfig is available it falls back to an in-process mock store.

## Development workflow (mandatory)

- **Issue first.** Every change starts with a GitHub issue (`bug_report` or
  `feature_request` template). If none exists, create it (`gh issue create`)
  before writing code or opening a branch. Never push directly to `main`.
- **Branch + PR.** Work on `feat/<slug>` or `fix/<slug>`; open a pull request
  whose body contains `Closes #<issue>`. The CI check `Issue linked` fails any
  PR without a linked issue (exempt: Dependabot/Renovate, or the `no-issue`
  label).
- **CodeRabbit reviews every PR.** Its project rules live in `.coderabbit.yaml`
  (repeating this file and CONTRIBUTING.md). Read the walkthrough and inline
  comments, fix what is right, reply (`@coderabbitai ...`) where it is wrong,
  and resolve the conversations before merging.
- **Merge only when CI is green and review conversations are resolved.** Report
  the real CI state; never claim green or merged without live evidence.

## Commands

### Backend (Go)

```bash
cd portal-backend

# Run tests
go test -v -count=1 ./...

# Run a single test file or package
go test -v -count=1 ./internal/api/...
go test -v -count=1 -run TestCreateVdiSession ./internal/api/

# Lint
golangci-lint run

# Generate TypeScript types from Go structs
go run cmd/typescriptify/main.go
```

### Frontend (TypeScript/React)

```bash
cd portal-frontend
npm run dev       # Vite dev server
npm run build     # tsc + vite build
npm run lint      # ESLint
```

### Operator console (TypeScript/React, separate codebase)

`portal-operator/` is a second, independent Vite app — the admin console. It is
deliberately NOT part of `portal-frontend`: ADR-05 requires that the user bundle
contain zero administrative code, and CI enforces that with a grep over
`portal-frontend/dist/`. Never import across the two projects; duplicate instead.

```bash
cd portal-operator
npm run dev       # Vite dev server on :5174 (base path /operator/)
npm run build     # tsc + vite build → dist-operator/
npm run lint      # ESLint
```

Both projects consume the same generated `src/types/shared.ts`; `make generate-types`
writes it to each of them.

### Local Kubernetes cluster (k3d mock, or full k3s stack)

```bash
make local-up-k3d    # Mock mode: k3d cluster, CRDs, in-memory store, generates .env.local
make local-down-k3d  # Tear down the k3d cluster

make local-up-k3s    # Full stack: real k3s install with KubeVirt VMs, Keycloak OIDC, JuiceFS
                      # storage, backend/frontend/registry all deployed as in-cluster
                      # resources (deploy/local-k3s/) — no host services/packages beyond k3s.
make local-down-k3s  # Uninstall k3s and everything it hosted

make local-status    # Show nodes, CRDs, VdiProfiles, VdiSessions (detects k3d or k3s)
```

### Running the stack locally

```bash
# With a real k3d cluster:
make local-up
make run-backend    # sources .env.local, listens on :8080
make run-frontend   # Vite dev server (proxies /api to :8080 via vite.config.ts)
make run-operator   # operator console on :5174 (same /api proxy)

# Without Kubernetes (pure mock mode):
make run-backend    # no .env.local → DynamicClient == nil → in-memory mock
make run-frontend
```

`make local-up-k3d` writes `OPERATOR_SUBJECTS="demo"` into `.env.local`. Without an
operator allowlist, `/api/v1/operator/*` is fail-closed and the console only ever
renders its refusal screen — see `internal/security/operator.go`.

### Type sync (Go → TypeScript)

```bash
make generate-types
# Reads portal-backend/pkg/apis/vdi/v1alpha1/types.go
# Writes portal-frontend/src/types/shared.ts  (DO NOT EDIT manually)
```

## Architecture

### Backend (`portal-backend/`)

**Entry point:** `cmd/server/main.go`

**Dual-mode operation** — every handler checks `DynamicClient != nil`:
- **Live mode**: all reads/writes go to Kubernetes CRDs via the dynamic client.
- **Mock mode**: data lives in the package-level `store` (`session_handler.go:mockStorage`). `ClearMockStore()` resets it between tests.

**Key packages:**
| Package | Responsibility |
|---|---|
| `internal/api` | Gin handlers, router setup, Kubernetes client init, mock store |
| `internal/controllers` | `ImageController` — reconciliation loop for `VdiBuildJob` CRDs; spawns Kaniko pods and syncs `VdiCustomImage` status |
| `internal/proxy` | WebSocket hijack for VNC; proxies the browser's WebSocket to the KubeVirt VMI's VNC port |
| `internal/security` | OIDC JWT verification (JWKS-backed), single-use visual tokens for VNC, MD5-based namespace hashing |
| `pkg/apis/vdi/v1alpha1` | Go struct definitions for all CRDs (VdiSession, VdiProfile, VdiSnippet, VdiCustomImage, VdiBuildJob, VdiBatchJob, VdiWorkloadCluster) |
| `cmd/typescriptify` | AST-based Go→TypeScript type generator |

**User isolation:** `HashUserNamespace(userId)` → `vdi-<md5(userId)>` — each user's resources live in their own Kubernetes namespace with zero-trust `NetworkPolicy`.

**Authentication flow:**
1. Most endpoints read `X-User-Id` header (no auth required in dev/mock mode).
2. Sensitive endpoints (`/vnc-token`, `/approved-snippets`, `/custom-images`, VNC proxy) require OIDC via `OIDCAuthMiddleware`.
3. VNC auth uses a two-step visual token → session cookie exchange to authenticate subsequent WebSocket + asset sub-requests.
4. When `OIDC_JWKS_URL` is empty or `VDI_LOCAL_MODE=true`, signature verification is bypassed; `mock-token-<username>` tokens are accepted.

**Image build pipeline:**
1. `POST /api/v1/custom-images` creates a `VdiCustomImage` CRD (with SHA-256 config hash for deduplication) and optionally a `VdiBuildJob` CRD.
2. `ImageController.Start()` polls `VdiBuildJob` CRDs every 5 s, generates a Dockerfile into a `ConfigMap`, and launches a Kaniko pod.
3. `GET /api/v1/custom-images/:id/logs` streams Kaniko pod logs via SSE.

### Frontend (`portal-frontend/`)

**Stack:** React 19, TypeScript 6, Tailwind CSS v4, Vite 8.

**Main views:**
- `src/views/Dashboard.tsx` — tabbed interface: VDI sessions, Batch jobs, Build (image customisation), Config (secrets).
- `src/views/CustomizationForm.tsx` — multi-step form for building custom images.
- `src/components/vdi/Console.tsx` — embedded VNC console using the VDI's WebSocket proxy.
- `src/components/vdi/SnippetGrid.tsx` — approved snippet picker used in the customisation form.

**Shared types:** `src/types/shared.ts` — auto-generated, never edit by hand.

### CRD group

All custom resources use API group `vdi.corp.internal/v1alpha1`. Definitions are in `deploy/crds/`. Key CRDs:
- `VdiProfile` (cluster-scoped) — VM image + default resources.
- `VdiSession` (namespace-scoped) — one per user VM.
- `VdiSnippet` (cluster-scoped) — admin-approved apt/pip/env packages.
- `VdiCustomImage` / `VdiBuildJob` (namespace-scoped) — custom image build pipeline.
- `VdiBatchJob` (namespace-scoped) — GPU batch workloads (UI only, no backend controller yet).

### Environment variables

| Variable | Purpose |
|---|---|
| `KUBECONFIG` | Path to kubeconfig; omit for mock mode |
| `NFS_MOUNT_PATH` | Root of simulated NFS home directories |
| `OIDC_JWKS_URL` | JWKS endpoint; omit to skip JWT verification |
| `OIDC_ISSUER` | Expected token issuer |
| `OIDC_AUDIENCE` | Expected token audience |
| `VDI_LOCAL_MODE` / `OIDC_LOCAL_MODE` | Force local/mock JWT mode |
| `GIT_CREDENTIAL_INTROSPECTION` | `true` enables `POST /api/v1/internal/git-credential/introspect` (CAP-25); off by default |

`make local-up` writes `.env.local` which `make run-backend` sources automatically.

# Kubernetes example

This directory contains a self-contained **development/example** Kubernetes deployment mirroring `../docker/docker-compose.multipod.yml`:

- one single-instance PostgreSQL 18 StatefulSet backed by a persistent volume claim;
- two stateless Komisar API replicas sharing that PostgreSQL database with a `PodDisruptionBudget` (`minAvailable: 1`);
- a ClusterIP Service for the API;
- `NetworkPolicy` isolation (limiting PostgreSQL `:5432` ingress strictly to `komisar-api` pods and denying outbound database egress) and `restricted` Pod Security Standards enforcement on the `komisar` namespace; and
- an optional, intentionally unreferenced HTTPS ingress template.

It is not a production chart. In particular, it does not provide highly available PostgreSQL, backups, TLS, DNS, or external secret management.

## Why PostgreSQL?

SQLite is the zero-config embedded default for one Komisar node. It is not a shared multi-writer database, so do not run multiple SQLite API replicas against one volume. This example uses PostgreSQL because Kubernetes deployments are normally horizontally scaled and restarted independently. Komisar coordinates schema bootstrap, JWKS initialization, janitor cleanup, and shared rate-limit counters across those replicas through PostgreSQL.

## Quick start with a local cluster

Prerequisites: `docker`, `kubectl`, and a local cluster such as kind, minikube, k3d, or Docker Desktop Kubernetes.

Build the image from the repository root:

```bash
docker build -f infra/docker/Dockerfile -t komisar:local .
```

Load it into your local cluster if needed:

```bash
# kind
kind load docker-image komisar:local

# or minikube
minikube image load komisar:local
```

If you use a remote cluster, push the image to your registry instead and update `image:` in `api-deployment.yaml`.

Apply the manifests with Kustomize:

```bash
kubectl apply -k infra/kubernetes
kubectl -n komisar rollout status statefulset/postgres
kubectl -n komisar rollout status deployment/komisar-api
```

Expose the API locally with port-forwarding:

```bash
kubectl -n komisar port-forward svc/komisar-api 3000:80
```

Then verify it from another terminal:

```bash
curl http://localhost:3000/healthz
curl http://localhost:3000/readyz
curl http://localhost:3000/.well-known/openid-configuration
```

Remove the example when finished:

```bash
kubectl delete namespace komisar
```

Deleting the namespace also deletes the example PostgreSQL persistent volume claims. Whether the backing volumes are removed depends on the storage class reclaim policy.

## Configuration notes

- `api-configmap.yaml` uses `API_ORIGIN=http://localhost:3000` and localhost `ALLOWED_ORIGINS` because the quickstart uses port-forwarding. When exposing the API through ingress, update these values to the public API and relying-party origins.
- `CLIENT_IP_HEADER` is unset by default, which matches the direct port-forward quickstart: only the connection peer address is trusted. Set it to the single header your ingress/controller overwrites (for example `x-real-ip` for ingress-nginx or `cf-connecting-ip` behind Cloudflare); every other client-supplied forwarded header is always ignored.
- `ingress.yaml` is an editable template only; ingress classes and DNS are cluster-specific, so `kustomization.yaml` deliberately does not reference it.
- The committed secret manifests use the same public development values as the Docker Compose examples. `NODE_ENV=production` rejects them. Use your cluster's secret-management mechanism for real credentials.
- `OPERATOR_TOKEN` (in `api-secret.yaml`) is the bearer credential for the admin/management API (`/v1/users`, `/v1/roles`, `/v1/invites`, `/v1/audit`, `/v1/stats`, `/metrics`); it is separate from the RP `CLIENT_SECRET` and production requires a non-default value of 24+ characters.
- `APP_SUB_PEPPER` derives pairwise subjects; rotating it without a migration plan changes user subjects. `JWKS_ENCRYPTION_KEY` encrypts private JWKS material; rotate it by setting `JWKS_ENCRYPTION_KEY_PREVIOUS` to the retired key so the stored key is re-encrypted on first use. See [docs/secret-rotation.md](../../docs/secret-rotation.md) for rotation procedures and the `APP_SUB_PEPPER` migration runbook.
- The PostgreSQL StatefulSet is only a convenience for a self-contained demo. Prefer a managed PostgreSQL service or a production-grade PostgreSQL operator for real deployments.

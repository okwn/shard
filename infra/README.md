# Infrastructure

This directory holds shared infrastructure assets that span beyond the MVP.

## Contents

| Directory | Purpose |
|-----------|---------|
| `docker/` | Shared Docker base images, compose overrides, and container configuration for future multi-service deployments |
| `k8s/` | *(future)* Kubernetes manifests, Helm charts, and operator definitions |
| `terraform/` | *(future)* Terraform modules for cloud infrastructure provisioning |

## Docker

The `docker/` directory is intended for:

- **Base images** used across multiple services (e.g., a common Go runtime layer)
- **Compose overrides** for multi-environment deployments (staging, production)
- **Container configuration** templates (nginx, Caddy, Traefik reverse proxy configs)
- **Build tooling** Dockerfiles for CI runners or helper containers

## Kubernetes

The `k8s/` directory is reserved for production-grade Kubernetes deployments. This is not part of the MVP scope.

## Terraform

The `terraform/` directory is reserved for infrastructure-as-code definitions. This is not part of the MVP scope.

---

**Note:** The MVP-specific Docker setup (development PostgreSQL, Redis, backend, frontend) lives in `shard-mvp/infra/docker/` and `shard-mvp/docker-compose.yml`.

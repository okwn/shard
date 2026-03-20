# Apps

This directory is reserved for future deployable applications that live outside the `shard-mvp` MVP boundary.

## Guiding Principle

Applications placed here must have:
- A clearly defined deployment surface (container, binary, lambda, etc.)
- Independent versioning from `shard-mvp`
- Their own `Dockerfile` or deployment configuration
- A `README.md` explaining the application's purpose, architecture, and deployment

## Why Separate from shard-mvp?

`shard-mvp` is intentionally scoped to the first runnable control-plane slice. It does not assume a particular deployment topology. As SHARD grows, additional deployable units will emerge naturally — an agent sidecar, a CLI registry server, a webhook processor, a policy engine — and those belong here.

## Future Candidates

| Application | Description |
|-------------|-------------|
| `shard-agent/` | Sidecar process for in-process secret injection into running services |
| `shard-gateway/` | API gateway with built-in secret forwarding and audit hooks |
| `shard-operator/` | Kubernetes operator for declarative secret management in K8s workloads |
| `shard-webhooks/` | Outbound webhook processor for audit events and SIEM integrations |

---

**Status:** This directory is currently empty and awaiting future applications.

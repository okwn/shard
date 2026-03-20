# RBAC Matrix

## Roles

- `owner`: full organization control, including security-sensitive administration
- `admin`: day-to-day operational administration without ownership transfer semantics
- `developer`: can work with secrets needed to build and run systems
- `viewer`: read-only visibility into limited workspace state

## Scope rules

- roles are assigned at the organization membership layer in the current model
- project and environment access is inherited from organization membership in the MVP
- service tokens inherit the role and scope assigned at creation time

## Permissions

| Action | Owner | Admin | Developer | Viewer |
| --- | --- | --- | --- | --- |
| View organization workspace | Yes | Yes | Yes | Yes |
| Create project | Yes | Yes | No | No |
| Create environment | Yes | Yes | Yes | No |
| List secret metadata | Yes | Yes | Yes | Yes |
| Create secret | Yes | Yes | Yes | No |
| Rotate secret | Yes | Yes | Yes | No |
| Reveal secret value | Yes | Yes | Yes | No |
| Create service token | Yes | Yes | No | No |
| Revoke service token | Yes | Yes | No | No |
| Read audit log | Yes | Yes | No | No |
| Manage memberships | Yes | Future | No | No |
| Change organization ownership | Yes | No | No | No |

## Notes on intent

- `viewer` is intentionally weak. It exists for visibility, not operation.
- `developer` can work with secrets because deployment work often requires rotation and validation, but cannot manage broader access primitives.
- `admin` can manage projects, environments, and tokens because those are operational control-plane actions.
- `owner` remains the only role intended to hold irreversible or organization-defining privileges as the product matures.

## Implementation guidance

- add new actions to the central policy first
- document the expected role behavior here before wiring handlers
- do not grant a permission in transport code that is not represented in the matrix

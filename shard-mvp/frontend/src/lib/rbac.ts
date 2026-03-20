import type { Role } from "../types/api";

type Permission =
  | "members:manage"
  | "members:view"
  | "projects:create"
  | "projects:update"
  | "projects:view"
  | "environments:create"
  | "environments:view"
  | "secrets:create"
  | "secrets:view"
  | "secrets:reveal"
  | "secrets:rotate"
  | "secrets:delete"
  | "tokens:create"
  | "tokens:view"
  | "tokens:revoke"
  | "audit:view";

const permissionMatrix: Record<Role, Permission[]> = {
  owner: [
    "members:manage",
    "members:view",
    "projects:create",
    "projects:update",
    "projects:view",
    "environments:create",
    "environments:view",
    "secrets:create",
    "secrets:view",
    "secrets:reveal",
    "secrets:rotate",
    "secrets:delete",
    "tokens:create",
    "tokens:view",
    "tokens:revoke",
    "audit:view"
  ],
  admin: [
    "members:manage",
    "members:view",
    "projects:create",
    "projects:update",
    "projects:view",
    "environments:create",
    "environments:view",
    "secrets:create",
    "secrets:view",
    "secrets:reveal",
    "secrets:rotate",
    "secrets:delete",
    "tokens:create",
    "tokens:view",
    "tokens:revoke",
    "audit:view"
  ],
  developer: [
    "members:view",
    "projects:view",
    "environments:create",
    "environments:view",
    "secrets:create",
    "secrets:view",
    "secrets:reveal",
    "secrets:rotate"
  ],
  viewer: ["members:view", "projects:view", "environments:view", "secrets:view"]
};

export function can(role: Role | undefined, permission: Permission) {
  if (!role) {
    return false;
  }
  return permissionMatrix[role].includes(permission);
}

export function canAssignRole(actorRole: Role | undefined, targetRole: Role) {
  if (!actorRole) {
    return false;
  }
  if (actorRole === "owner") {
    return true;
  }
  if (actorRole === "admin") {
    return targetRole !== "owner";
  }
  return false;
}

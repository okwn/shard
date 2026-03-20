import { formatRelativeRole, isProductionEnvironment } from "../../lib/format";
import type { Environment, Role } from "../../types/api";

export function RoleBadge({ role }: { role: Role }) {
  return <span className={`badge badge-role badge-role-${role}`}>{formatRelativeRole(role)}</span>;
}

export function EnvironmentBadge({ environment }: { environment: Pick<Environment, "slug" | "name"> }) {
  return (
    <span className={`badge ${isProductionEnvironment(environment) ? "badge-production" : "badge-environment"}`}>
      {environment.name}
    </span>
  );
}

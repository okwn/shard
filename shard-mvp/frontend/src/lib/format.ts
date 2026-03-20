import type { Environment, Role } from "../types/api";

export function formatTimestamp(value?: string) {
  if (!value) {
    return "-";
  }
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(new Date(value));
}

export function formatRelativeRole(role: Role) {
  switch (role) {
    case "owner":
      return "Owner";
    case "admin":
      return "Admin";
    case "developer":
      return "Developer";
    case "viewer":
      return "Viewer";
  }
}

export function maskSecret(value?: string) {
  if (!value) {
    return "••••••••••••••••";
  }
  return `${"•".repeat(Math.min(Math.max(value.length, 12), 24))}`;
}

export function isProductionEnvironment(environment?: Pick<Environment, "slug" | "name">) {
  if (!environment) {
    return false;
  }
  const sample = `${environment.slug} ${environment.name}`.toLowerCase();
  return sample.includes("production") || sample.includes("prod");
}

export function truncate(value: string, length = 18) {
  if (value.length <= length) {
    return value;
  }
  return `${value.slice(0, length)}…`;
}

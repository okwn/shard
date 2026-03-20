const preferredOrgKey = "shard.preferred_org";

export function readPreferredOrgId() {
  return window.localStorage.getItem(preferredOrgKey);
}

export function writePreferredOrgId(organizationId: string) {
  window.localStorage.setItem(preferredOrgKey, organizationId);
}

export function clearPreferredOrgId() {
  window.localStorage.removeItem(preferredOrgKey);
}

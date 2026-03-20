import { useMemo } from "react";
import { useParams } from "react-router-dom";
import { useAuth } from "./useAuth";

export function useOrganizationScope() {
  const params = useParams();
  const { memberships, preferredOrgId } = useAuth();
  const organizationId = params.orgId ?? preferredOrgId ?? memberships[0]?.organization_id ?? "";

  const membership = useMemo(
    () => memberships.find((entry) => entry.organization_id === organizationId) ?? null,
    [memberships, organizationId]
  );

  return {
    organizationId,
    membership
  };
}

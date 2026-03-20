import { useMemo, useState } from "react";
import { shardApi } from "../api/shard";
import { Card } from "../components/ui/Card";
import { FieldGroup, TextInput } from "../components/ui/FormField";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Notice } from "../components/ui/Notice";
import { PageHeader } from "../components/ui/PageHeader";
import { Table, TableEmpty } from "../components/ui/Table";
import { useAsyncData } from "../hooks/useAsyncData";
import { useOrganizationScope } from "../hooks/useOrganizationScope";
import { formatTimestamp } from "../lib/format";
import { can } from "../lib/rbac";

export function AuditLogPage() {
  const { organizationId, membership } = useOrganizationScope();
  const [filter, setFilter] = useState("");
  const auditQuery = useAsyncData(
    () => shardApi.listAudit(organizationId, 100),
    [membership?.role, organizationId],
    Boolean(organizationId && can(membership?.role, "audit:view"))
  );

  const items = useMemo(() => {
    const sample = filter.trim().toLowerCase();
    if (!sample) {
      return auditQuery.data?.items ?? [];
    }
    return (auditQuery.data?.items ?? []).filter((entry) => {
      return (
        entry.action.toLowerCase().includes(sample) ||
        entry.resource_type.toLowerCase().includes(sample) ||
        JSON.stringify(entry.metadata).toLowerCase().includes(sample)
      );
    });
  }, [auditQuery.data, filter]);

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Audit"
        title={membership?.organization_name ?? "Audit log"}
        description="Sensitive activity is recorded here. Reveals, rotations, role changes, and token events should all be reviewable."
      />

      {!can(membership?.role, "audit:view") ? (
        <Notice message="Only owners and admins can read audit history." tone="danger" />
      ) : (
        <Card title="Audit events">
          <div className="toolbar">
            <FieldGroup label="Filter">
              <TextInput onChange={(event) => setFilter(event.target.value)} placeholder="Filter by action or metadata" value={filter} />
            </FieldGroup>
          </div>

          {auditQuery.loading ? (
            <LoadingBlock label="Loading audit log..." />
          ) : auditQuery.error ? (
            <Notice message={auditQuery.error} tone="danger" />
          ) : (
            <Table>
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Metadata</th>
                  <th>When</th>
                </tr>
              </thead>
              <tbody>
                {items.length === 0 ? (
                  <TableEmpty colSpan={4}>No audit events match the current filter.</TableEmpty>
                ) : (
                  items.map((entry) => (
                    <tr key={entry.id}>
                      <td>{entry.action}</td>
                      <td>{entry.resource_type}</td>
                      <td>
                        <code>{JSON.stringify(entry.metadata)}</code>
                      </td>
                      <td>{formatTimestamp(entry.created_at)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </Table>
          )}
        </Card>
      )}
    </div>
  );
}

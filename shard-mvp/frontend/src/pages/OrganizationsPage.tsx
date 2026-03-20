import { FormEvent, useMemo, useState } from "react";
import { shardApi } from "../api/shard";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { FieldGroup, SelectInput, TextInput } from "../components/ui/FormField";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Notice } from "../components/ui/Notice";
import { PageHeader } from "../components/ui/PageHeader";
import { RoleBadge } from "../components/ui/StatusBadge";
import { Table, TableEmpty } from "../components/ui/Table";
import { can, canAssignRole } from "../lib/rbac";
import { useAsyncData } from "../hooks/useAsyncData";
import { useOrganizationScope } from "../hooks/useOrganizationScope";
import type { Role } from "../types/api";

const roleOptions: Role[] = ["owner", "admin", "developer", "viewer"];

export function OrganizationsPage() {
  const { organizationId, membership } = useOrganizationScope();
  const [invite, setInvite] = useState({ email: "", role: "developer" as Role });
  const [pendingRoles, setPendingRoles] = useState<Record<string, Role>>({});
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const membersQuery = useAsyncData(() => shardApi.listMembers(organizationId), [organizationId], Boolean(organizationId));
  const members = membersQuery.data?.items ?? [];
  const canManageMembers = can(membership?.role, "members:manage");

  const roleMap = useMemo(
    () =>
      Object.fromEntries(
        members.map((member) => [member.id, (pendingRoles[member.id] ?? member.role) as Role])
      ) as Record<string, Role>,
    [members, pendingRoles]
  );

  async function handleInvite(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);

    try {
      await shardApi.inviteMember(organizationId, invite);
      setInvite({ email: "", role: "developer" });
      setNotice(`Invited ${invite.email}.`);
      await membersQuery.reload();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to invite member");
    }
  }

  async function handleRoleUpdate(memberId: string) {
    setError(null);
    const role = roleMap[memberId];
    try {
      await shardApi.updateMemberRole(organizationId, memberId, { role });
      setNotice("Member role updated.");
      await membersQuery.reload();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to update role");
    }
  }

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Organization"
        title={membership?.organization_name ?? "Members"}
        description="Control who can administer the org, create secrets, reveal values, and manage service tokens."
      />
      {error ? <Notice message={error} tone="danger" /> : null}
      {notice ? <Notice message={notice} tone="success" /> : null}

      <div className="content-grid">
        <Card title="Members" subtitle="Roles are enforced server-side and mirrored here in the UI.">
          {membersQuery.loading ? (
            <LoadingBlock label="Loading members..." />
          ) : membersQuery.error ? (
            <Notice message={membersQuery.error} tone="danger" />
          ) : members.length === 0 ? (
            <EmptyState body="No members found for this organization." title="No members" />
          ) : (
            <Table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Updated</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {members.map((member) => (
                  <tr key={member.id}>
                    <td>{member.full_name}</td>
                    <td>{member.email}</td>
                    <td>
                      {canManageMembers ? (
                        <SelectInput
                          disabled={!canAssignRole(membership?.role, roleMap[member.id])}
                          onChange={(event) =>
                            setPendingRoles((current) => ({
                              ...current,
                              [member.id]: event.target.value as Role
                            }))
                          }
                          value={roleMap[member.id]}
                        >
                          {roleOptions.map((role) => (
                            <option disabled={!canAssignRole(membership?.role, role)} key={role} value={role}>
                              {role}
                            </option>
                          ))}
                        </SelectInput>
                      ) : (
                        <RoleBadge role={member.role} />
                      )}
                    </td>
                    <td>{member.updated_at.slice(0, 10)}</td>
                    <td>
                      {canManageMembers ? (
                        <Button
                          disabled={!canAssignRole(membership?.role, roleMap[member.id]) || roleMap[member.id] === member.role}
                          onClick={() => void handleRoleUpdate(member.id)}
                          size="sm"
                          type="button"
                          variant="ghost"
                        >
                          Save role
                        </Button>
                      ) : (
                        "-"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>

        <Card title="Invite member" subtitle="Invite flow is simplified for the MVP: the user must already have an account.">
          {canManageMembers ? (
            <form className="form-stack" onSubmit={handleInvite}>
              <FieldGroup label="Email">
                <TextInput
                  onChange={(event) => setInvite((current) => ({ ...current, email: event.target.value }))}
                  required
                  type="email"
                  value={invite.email}
                />
              </FieldGroup>
              <FieldGroup label="Role">
                <SelectInput
                  onChange={(event) => setInvite((current) => ({ ...current, role: event.target.value as Role }))}
                  value={invite.role}
                >
                  {roleOptions.map((role) => (
                    <option disabled={!canAssignRole(membership?.role, role)} key={role} value={role}>
                      {role}
                    </option>
                  ))}
                </SelectInput>
              </FieldGroup>
              <Button type="submit" variant="primary">
                Invite member
              </Button>
            </form>
          ) : (
            <EmptyState
              body="Only owners and admins can invite or re-role members."
              title="Insufficient role"
            />
          )}
        </Card>
      </div>
    </div>
  );
}

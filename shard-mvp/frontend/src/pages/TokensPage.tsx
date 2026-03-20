import { FormEvent, useState } from "react";
import { shardApi } from "../api/shard";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { EmptyState } from "../components/ui/EmptyState";
import { FieldGroup, SelectInput, TextInput } from "../components/ui/FormField";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Notice } from "../components/ui/Notice";
import { PageHeader } from "../components/ui/PageHeader";
import { RoleBadge } from "../components/ui/StatusBadge";
import { Table, TableEmpty } from "../components/ui/Table";
import { formatTimestamp, truncate } from "../lib/format";
import { can } from "../lib/rbac";
import { useAsyncData } from "../hooks/useAsyncData";
import { useOrganizationScope } from "../hooks/useOrganizationScope";
import type { Role } from "../types/api";

export function TokensPage() {
  const { organizationId, membership } = useOrganizationScope();
  const [form, setForm] = useState({
    name: "",
    role: "developer" as Role,
    project_id: "",
    expires_at: ""
  });
  const [plaintextToken, setPlaintextToken] = useState<string | null>(null);
  const [tokenToRevoke, setTokenToRevoke] = useState<{ id: string; name: string } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const pageQuery = useAsyncData(
    async () => {
      const [tokens, projects] = await Promise.all([
        shardApi.listTokens(organizationId),
        shardApi.listProjects(organizationId)
      ]);
      return {
        tokens: tokens.items,
        projects: projects.items
      };
    },
    [membership?.role, organizationId],
    Boolean(organizationId && can(membership?.role, "tokens:view"))
  );

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      const created = await shardApi.createToken(organizationId, {
        name: form.name,
        role: form.role,
        project_id: form.project_id || undefined,
        expires_at: form.expires_at ? new Date(form.expires_at).toISOString() : undefined
      });
      setPlaintextToken(created.plaintext_token);
      setForm({ name: "", role: "developer", project_id: "", expires_at: "" });
      setNotice("Service token created. Copy the plaintext token now.");
      await pageQuery.reload();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to create token");
    }
  }

  async function handleRevoke() {
    if (!tokenToRevoke) {
      return;
    }
    setError(null);
    try {
      await shardApi.revokeToken(tokenToRevoke.id);
      setNotice(`${tokenToRevoke.name} revoked.`);
      await pageQuery.reload();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to revoke token");
    } finally {
      setTokenToRevoke(null);
    }
  }

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Tokens"
        title={membership?.organization_name ?? "Service tokens"}
        description="Issue scoped machine credentials carefully. Tokens are displayed once and then only stored as hashes."
      />
      {plaintextToken ? <Notice message={plaintextToken} title="Copy token now" tone="warning" /> : null}
      {error ? <Notice message={error} tone="danger" /> : null}
      {notice ? <Notice message={notice} tone="success" /> : null}

      {!can(membership?.role, "tokens:view") ? (
        <Notice message="Only owners and admins can view service tokens." tone="danger" />
      ) : null}

      <div className="content-grid">
        <Card title="Issued tokens">
          {pageQuery.loading ? (
            <LoadingBlock label="Loading tokens..." />
          ) : pageQuery.error ? (
            <Notice message={pageQuery.error} tone="danger" />
          ) : (
            <Table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Scope</th>
                  <th>Role</th>
                  <th>Expiry</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {(pageQuery.data?.tokens ?? []).length === 0 ? (
                  <TableEmpty colSpan={5}>No service tokens exist for this organization.</TableEmpty>
                ) : (
                  pageQuery.data?.tokens.map((token) => (
                    <tr key={token.id}>
                      <td>
                        <strong>{token.name}</strong>
                        <div className="table-subtext">{truncate(token.token_prefix, 14)}</div>
                      </td>
                      <td>{token.project_id ? "Project-scoped" : "Organization"}</td>
                      <td>
                        <RoleBadge role={token.role} />
                      </td>
                      <td>{formatTimestamp(token.expires_at)}</td>
                      <td>
                        {can(membership?.role, "tokens:revoke") ? (
                          <Button onClick={() => setTokenToRevoke({ id: token.id, name: token.name })} size="sm" type="button" variant="ghost">
                            Revoke
                          </Button>
                        ) : (
                          "-"
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </Table>
          )}
        </Card>

        <Card title="Create service token">
          {can(membership?.role, "tokens:create") ? (
            <form className="form-stack" onSubmit={handleCreate}>
              <FieldGroup label="Token name">
                <TextInput
                  onChange={(event) => setForm((current) => ({ ...current, name: event.target.value }))}
                  required
                  value={form.name}
                />
              </FieldGroup>
              <FieldGroup label="Role">
                <SelectInput
                  onChange={(event) => setForm((current) => ({ ...current, role: event.target.value as Role }))}
                  value={form.role}
                >
                  <option value="admin">admin</option>
                  <option value="developer">developer</option>
                  <option value="viewer">viewer</option>
                </SelectInput>
              </FieldGroup>
              <FieldGroup label="Optional project scope">
                <SelectInput
                  onChange={(event) => setForm((current) => ({ ...current, project_id: event.target.value }))}
                  value={form.project_id}
                >
                  <option value="">Organization-wide</option>
                  {(pageQuery.data?.projects ?? []).map((project) => (
                    <option key={project.id} value={project.id}>
                      {project.name}
                    </option>
                  ))}
                </SelectInput>
              </FieldGroup>
              <FieldGroup label="Optional expiry">
                <TextInput
                  onChange={(event) => setForm((current) => ({ ...current, expires_at: event.target.value }))}
                  type="datetime-local"
                  value={form.expires_at}
                />
              </FieldGroup>
              <Button type="submit" variant="primary">
                Issue token
              </Button>
            </form>
          ) : (
            <EmptyState
              body="Only owners and admins can create or revoke service tokens."
              title="Token management disabled"
            />
          )}
        </Card>
      </div>

      <ConfirmDialog
        body={`Revoke ${tokenToRevoke?.name}. Existing clients using this token will lose access immediately.`}
        confirmLabel="Revoke token"
        onCancel={() => setTokenToRevoke(null)}
        onConfirm={() => void handleRevoke()}
        open={tokenToRevoke !== null}
        title="Revoke service token"
        tone="danger"
      />
    </div>
  );
}

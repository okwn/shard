import { FormEvent, useMemo, useState } from "react";
import { Navigate, Link } from "react-router-dom";
import { shardApi } from "../api/shard";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { FieldGroup, TextInput } from "../components/ui/FormField";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Notice } from "../components/ui/Notice";
import { PageHeader } from "../components/ui/PageHeader";
import { RoleBadge } from "../components/ui/StatusBadge";
import { Table, TableEmpty } from "../components/ui/Table";
import { formatTimestamp } from "../lib/format";
import { useAuth } from "../hooks/useAuth";
import { useAsyncData } from "../hooks/useAsyncData";
import { useOrganizationScope } from "../hooks/useOrganizationScope";
import { can } from "../lib/rbac";

export function DashboardPage() {
  const { memberships, preferredOrgId, refreshSession } = useAuth();
  const { organizationId, membership } = useOrganizationScope();
  const [form, setForm] = useState({ name: "", slug: "" });
  const [submitting, setSubmitting] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const hasOrganizations = memberships.length > 0;
  const orgStats = useAsyncData(
    async () => {
      const projects = await shardApi.listProjects(organizationId);
      const [tokens, audit] = await Promise.all([
        can(membership?.role, "tokens:view") ? shardApi.listTokens(organizationId) : Promise.resolve({ items: [] }),
        can(membership?.role, "audit:view") ? shardApi.listAudit(organizationId, 10) : Promise.resolve({ items: [] })
      ]);
      return {
        projects: projects.items,
        tokens: tokens.items,
        audit: audit.items
      };
    },
    [membership?.role, organizationId],
    Boolean(organizationId)
  );

  const latestAudit = useMemo(() => orgStats.data?.audit ?? [], [orgStats.data]);

  async function handleCreateOrganization(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError(null);

    try {
      const created = await shardApi.createOrganization(form);
      await refreshSession();
      setNotice(`Organization ${created.name} created.`);
      setForm({ name: "", slug: "" });
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to create organization");
    } finally {
      setSubmitting(false);
    }
  }

  if (!hasOrganizations) {
    return (
      <div className="page-stack">
        <PageHeader
          eyebrow="Onboarding"
          title="Create your first organization"
          description="SHARD is team-scoped. Start by creating an organization, then add projects, environments, and secrets."
        />
        <Card title="Bootstrap organization">
          {error ? <Notice message={error} tone="danger" /> : null}
          {notice ? <Notice message={notice} tone="success" /> : null}
          <form className="form-stack" onSubmit={handleCreateOrganization}>
            <FieldGroup label="Organization name">
              <TextInput
                onChange={(event) => setForm((current) => ({ ...current, name: event.target.value }))}
                required
                value={form.name}
              />
            </FieldGroup>
            <FieldGroup hint="Lowercase kebab-case." label="Slug">
              <TextInput
                onChange={(event) => setForm((current) => ({ ...current, slug: event.target.value }))}
                pattern="^[a-z0-9]+(?:-[a-z0-9]+)*$"
                required
                value={form.slug}
              />
            </FieldGroup>
            <Button disabled={submitting} type="submit" variant="primary">
              {submitting ? "Creating..." : "Create organization"}
            </Button>
          </form>
        </Card>
      </div>
    );
  }

  if (!organizationId && preferredOrgId) {
    return <Navigate replace to={`/orgs/${preferredOrgId}`} />;
  }

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Overview"
        title={membership?.organization_name ?? "Organization"}
        description="Monitor the current workspace, recent activity, and entry points into projects, members, tokens, and audit logs."
      />

      {notice ? <Notice message={notice} tone="success" /> : null}

      {orgStats.loading ? (
        <LoadingBlock label="Loading workspace overview..." />
      ) : orgStats.error ? (
        <Notice message={orgStats.error} tone="danger" />
      ) : (
        <>
          <div className="stats-grid">
            <Card title="Projects">
              <div className="metric">{orgStats.data?.projects.length ?? 0}</div>
            </Card>
            {can(membership?.role, "tokens:view") ? (
              <Card title="Service tokens">
                <div className="metric">{orgStats.data?.tokens.length ?? 0}</div>
              </Card>
            ) : null}
            <Card title="Membership role">
              {membership ? <RoleBadge role={membership.role} /> : <span>-</span>}
            </Card>
          </div>

          <div className="content-grid">
            <Card title="Projects" subtitle="Open a project to manage environments and secrets.">
              {orgStats.data?.projects.length ? (
                <div className="list-stack">
                  {orgStats.data.projects.map((project) => (
                    <Link className="list-link" key={project.id} to={`/orgs/${organizationId}/projects/${project.id}/environments`}>
                      <strong>{project.name}</strong>
                      <span>{project.description || project.slug}</span>
                    </Link>
                  ))}
                </div>
              ) : (
                <EmptyState
                  body="No projects exist yet. Owners and admins can add the first project from the Projects page."
                  title="No projects"
                />
              )}
            </Card>

            {can(membership?.role, "audit:view") ? (
              <Card title="Recent audit activity" subtitle="Sensitive actions appear here first.">
                <Table>
                  <thead>
                    <tr>
                      <th>Action</th>
                      <th>Resource</th>
                      <th>When</th>
                    </tr>
                  </thead>
                  <tbody>
                    {latestAudit.length === 0 ? (
                      <TableEmpty colSpan={3}>No audit events recorded yet.</TableEmpty>
                    ) : (
                      latestAudit.map((entry) => (
                        <tr key={entry.id}>
                          <td>{entry.action}</td>
                          <td>{entry.resource_type}</td>
                          <td>{formatTimestamp(entry.created_at)}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </Table>
              </Card>
            ) : null}
          </div>
        </>
      )}
    </div>
  );
}

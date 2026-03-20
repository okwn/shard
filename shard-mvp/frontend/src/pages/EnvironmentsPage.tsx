import { FormEvent, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { shardApi } from "../api/shard";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { FieldGroup, TextInput } from "../components/ui/FormField";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Notice } from "../components/ui/Notice";
import { PageHeader } from "../components/ui/PageHeader";
import { EnvironmentBadge } from "../components/ui/StatusBadge";
import { useAsyncData } from "../hooks/useAsyncData";
import { useOrganizationScope } from "../hooks/useOrganizationScope";
import { can } from "../lib/rbac";

export function EnvironmentsPage() {
  const { projectId = "" } = useParams();
  const { organizationId, membership } = useOrganizationScope();
  const [form, setForm] = useState({ name: "", slug: "" });
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const pageQuery = useAsyncData(
    async () => {
      const [projects, environments] = await Promise.all([
        shardApi.listProjects(organizationId),
        shardApi.listEnvironments(projectId)
      ]);
      return {
        project: projects.items.find((entry) => entry.id === projectId) ?? null,
        environments: environments.items
      };
    },
    [organizationId, projectId],
    Boolean(organizationId && projectId)
  );

  const project = pageQuery.data?.project ?? null;
  const environments = useMemo(() => pageQuery.data?.environments ?? [], [pageQuery.data]);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);

    try {
      await shardApi.createEnvironment(projectId, form);
      setForm({ name: "", slug: "" });
      setNotice("Environment created.");
      await pageQuery.reload();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to create environment");
    }
  }

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Environments"
        title={project?.name ?? "Project environments"}
        description="Separate development, staging, and production boundaries with clearly visible risk signals."
      />
      {error ? <Notice message={error} tone="danger" /> : null}
      {notice ? <Notice message={notice} tone="success" /> : null}

      <div className="content-grid">
        <Card title="Environment list">
          {pageQuery.loading ? (
            <LoadingBlock label="Loading environments..." />
          ) : pageQuery.error ? (
            <Notice message={pageQuery.error} tone="danger" />
          ) : environments.length === 0 ? (
            <EmptyState body="No environments have been defined for this project." title="No environments" />
          ) : (
            <div className="list-stack">
              {environments.map((environment) => (
                <div className="list-item" key={environment.id}>
                  <div className="list-item-main">
                    <EnvironmentBadge environment={environment} />
                    <span>{environment.slug}</span>
                  </div>
                  <Link
                    className="button button-ghost button-sm"
                    to={`/orgs/${organizationId}/projects/${projectId}/environments/${environment.id}/secrets`}
                  >
                    View secrets
                  </Link>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card title="Create environment">
          {can(membership?.role, "environments:create") ? (
            <form className="form-stack" onSubmit={handleCreate}>
              <FieldGroup label="Name">
                <TextInput
                  onChange={(event) => setForm((current) => ({ ...current, name: event.target.value }))}
                  required
                  value={form.name}
                />
              </FieldGroup>
              <FieldGroup hint="Use obvious names like development, staging, or production." label="Slug">
                <TextInput
                  onChange={(event) => setForm((current) => ({ ...current, slug: event.target.value }))}
                  pattern="^[a-z0-9]+(?:-[a-z0-9]+)*$"
                  required
                  value={form.slug}
                />
              </FieldGroup>
              <Button type="submit" variant="primary">
                Create environment
              </Button>
            </form>
          ) : (
            <EmptyState
              body="Your role can view environments but cannot create them."
              title="Environment creation disabled"
            />
          )}
        </Card>
      </div>
    </div>
  );
}

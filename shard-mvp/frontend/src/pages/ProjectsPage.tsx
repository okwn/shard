import { FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { shardApi } from "../api/shard";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { FieldGroup, TextArea, TextInput } from "../components/ui/FormField";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Notice } from "../components/ui/Notice";
import { PageHeader } from "../components/ui/PageHeader";
import { useAsyncData } from "../hooks/useAsyncData";
import { useOrganizationScope } from "../hooks/useOrganizationScope";
import { can } from "../lib/rbac";

export function ProjectsPage() {
  const { organizationId, membership } = useOrganizationScope();
  const [createForm, setCreateForm] = useState({ name: "", slug: "", description: "" });
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingForm, setEditingForm] = useState({ name: "", description: "" });
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const projectsQuery = useAsyncData(() => shardApi.listProjects(organizationId), [organizationId], Boolean(organizationId));
  const projects = projectsQuery.data?.items ?? [];

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      await shardApi.createProject(organizationId, createForm);
      setCreateForm({ name: "", slug: "", description: "" });
      setNotice("Project created.");
      await projectsQuery.reload();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to create project");
    }
  }

  async function handleUpdate(projectId: string) {
    setError(null);
    try {
      await shardApi.updateProject(projectId, editingForm);
      setNotice("Project updated.");
      setEditingId(null);
      await projectsQuery.reload();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to update project");
    }
  }

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Projects"
        title={membership?.organization_name ?? "Projects"}
        description="Projects establish the next permission and environment boundary inside an organization."
      />
      {error ? <Notice message={error} tone="danger" /> : null}
      {notice ? <Notice message={notice} tone="success" /> : null}

      <div className="content-grid">
        <Card title="Projects list">
          {projectsQuery.loading ? (
            <LoadingBlock label="Loading projects..." />
          ) : projectsQuery.error ? (
            <Notice message={projectsQuery.error} tone="danger" />
          ) : projects.length === 0 ? (
            <EmptyState body="No projects exist yet." title="No projects" />
          ) : (
            <div className="list-stack">
              {projects.map((project) => (
                <div className="list-item" key={project.id}>
                  <div className="list-item-main">
                    <strong>{project.name}</strong>
                    <span>{project.description || project.slug}</span>
                  </div>
                  <div className="list-actions">
                    <Link className="button button-ghost button-sm" to={`/orgs/${organizationId}/projects/${project.id}/environments`}>
                      Environments
                    </Link>
                    {can(membership?.role, "projects:update") ? (
                      <Button
                        onClick={() => {
                          setEditingId(project.id);
                          setEditingForm({
                            name: project.name,
                            description: project.description
                          });
                        }}
                        size="sm"
                        type="button"
                        variant="ghost"
                      >
                        Edit
                      </Button>
                    ) : null}
                  </div>
                  {editingId === project.id ? (
                    <div className="embedded-form">
                      <FieldGroup label="Name">
                        <TextInput
                          onChange={(event) => setEditingForm((current) => ({ ...current, name: event.target.value }))}
                          value={editingForm.name}
                        />
                      </FieldGroup>
                      <FieldGroup label="Description">
                        <TextArea
                          onChange={(event) =>
                            setEditingForm((current) => ({ ...current, description: event.target.value }))
                          }
                          value={editingForm.description}
                        />
                      </FieldGroup>
                      <div className="inline-actions">
                        <Button onClick={() => setEditingId(null)} type="button" variant="ghost">
                          Cancel
                        </Button>
                        <Button onClick={() => void handleUpdate(project.id)} type="button" variant="primary">
                          Save project
                        </Button>
                      </div>
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card title="Create project">
          {can(membership?.role, "projects:create") ? (
            <form className="form-stack" onSubmit={handleCreate}>
              <FieldGroup label="Name">
                <TextInput
                  onChange={(event) => setCreateForm((current) => ({ ...current, name: event.target.value }))}
                  required
                  value={createForm.name}
                />
              </FieldGroup>
              <FieldGroup hint="Lowercase kebab-case." label="Slug">
                <TextInput
                  onChange={(event) => setCreateForm((current) => ({ ...current, slug: event.target.value }))}
                  pattern="^[a-z0-9]+(?:-[a-z0-9]+)*$"
                  required
                  value={createForm.slug}
                />
              </FieldGroup>
              <FieldGroup label="Description">
                <TextArea
                  onChange={(event) =>
                    setCreateForm((current) => ({ ...current, description: event.target.value }))
                  }
                  value={createForm.description}
                />
              </FieldGroup>
              <Button type="submit" variant="primary">
                Create project
              </Button>
            </form>
          ) : (
            <EmptyState
              body="Only owners and admins can create or update projects."
              title="Read-only access"
            />
          )}
        </Card>
      </div>
    </div>
  );
}

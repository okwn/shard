import { FormEvent, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { shardApi } from "../api/shard";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { EmptyState } from "../components/ui/EmptyState";
import { FieldGroup, TextArea, TextInput } from "../components/ui/FormField";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Notice } from "../components/ui/Notice";
import { PageHeader } from "../components/ui/PageHeader";
import { EnvironmentBadge } from "../components/ui/StatusBadge";
import { Table, TableEmpty } from "../components/ui/Table";
import { MaskedSecretValue } from "../features/secrets/MaskedSecretValue";
import { useAsyncData } from "../hooks/useAsyncData";
import { useOrganizationScope } from "../hooks/useOrganizationScope";
import { can } from "../lib/rbac";

export function SecretsPage() {
  const { projectId = "", environmentId = "" } = useParams();
  const { organizationId, membership } = useOrganizationScope();
  const [form, setForm] = useState({ key: "", description: "", value: "" });
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [secretToReveal, setSecretToReveal] = useState<{ id: string; key: string } | null>(null);
  const [secretToDelete, setSecretToDelete] = useState<{ id: string; key: string } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const pageQuery = useAsyncData(
    async () => {
      const [environments, secrets] = await Promise.all([
        shardApi.listEnvironments(projectId),
        shardApi.listSecrets(environmentId)
      ]);
      return {
        environment: environments.items.find((entry) => entry.id === environmentId) ?? null,
        secrets: secrets.items
      };
    },
    [projectId, environmentId],
    Boolean(projectId && environmentId)
  );

  const environment = pageQuery.data?.environment ?? null;
  const secrets = useMemo(() => pageQuery.data?.secrets ?? [], [pageQuery.data]);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);

    try {
      await shardApi.createSecret(environmentId, form);
      setForm({ key: "", description: "", value: "" });
      setNotice("Secret encrypted and stored.");
      await pageQuery.reload();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to create secret");
    }
  }

  async function handleReveal() {
    if (!secretToReveal) {
      return;
    }
    setError(null);

    try {
      const revealedSecret = await shardApi.revealSecret(secretToReveal.id);
      setRevealed((current) => ({
        ...current,
        [secretToReveal.id]: revealedSecret.value
      }));
      setNotice(`${secretToReveal.key} revealed. Audit event recorded.`);
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to reveal secret");
    } finally {
      setSecretToReveal(null);
    }
  }

  async function handleDelete() {
    if (!secretToDelete) {
      return;
    }
    setError(null);

    try {
      await shardApi.deleteSecret(secretToDelete.id);
      setNotice(`${secretToDelete.key} archived.`);
      setRevealed((current) => {
        const next = { ...current };
        delete next[secretToDelete.id];
        return next;
      });
      await pageQuery.reload();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to archive secret");
    } finally {
      setSecretToDelete(null);
    }
  }

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Secrets"
        title={environment ? environment.name : "Environment secrets"}
        description="Values are masked by default. Reveals require explicit action and are audit logged."
      />
      {environment ? (
        <div className="inline-meta">
          <EnvironmentBadge environment={environment} />
          <span>{environment.slug}</span>
        </div>
      ) : null}
      {environment && (environment.slug.includes("prod") || environment.slug.includes("production")) ? (
        <Notice
          message="This environment looks like production. Treat reveal and rotation actions as operationally sensitive."
          tone="warning"
        />
      ) : null}
      {error ? <Notice message={error} tone="danger" /> : null}
      {notice ? <Notice message={notice} tone="success" /> : null}

      <div className="content-grid">
        <Card title="Secrets list">
          {pageQuery.loading ? (
            <LoadingBlock label="Loading secrets..." />
          ) : pageQuery.error ? (
            <Notice message={pageQuery.error} tone="danger" />
          ) : (
            <Table>
              <thead>
                <tr>
                  <th>Key</th>
                  <th>Description</th>
                  <th>Current value</th>
                  <th>Version</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {secrets.length === 0 ? (
                  <TableEmpty colSpan={5}>No secrets stored in this environment.</TableEmpty>
                ) : (
                  secrets.map((secret) => (
                    <tr key={secret.id}>
                      <td>{secret.key}</td>
                      <td>{secret.description || "-"}</td>
                      <td>
                        <MaskedSecretValue revealedValue={revealed[secret.id]} />
                      </td>
                      <td>v{secret.latest_version}</td>
                      <td>
                        <div className="inline-actions">
                          {can(membership?.role, "secrets:reveal") ? (
                            <Button onClick={() => setSecretToReveal({ id: secret.id, key: secret.key })} size="sm" type="button" variant="ghost">
                              Reveal
                            </Button>
                          ) : null}
                          <Link
                            className="button button-ghost button-sm"
                            to={`/orgs/${organizationId}/projects/${projectId}/environments/${environmentId}/secrets/${secret.id}`}
                          >
                            Detail
                          </Link>
                          {can(membership?.role, "secrets:delete") ? (
                            <Button onClick={() => setSecretToDelete({ id: secret.id, key: secret.key })} size="sm" type="button" variant="ghost">
                              Archive
                            </Button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </Table>
          )}
        </Card>

        <Card title="Store secret">
          {can(membership?.role, "secrets:create") ? (
            <form className="form-stack" onSubmit={handleCreate}>
              <FieldGroup label="Key">
                <TextInput
                  onChange={(event) => setForm((current) => ({ ...current, key: event.target.value }))}
                  required
                  value={form.key}
                />
              </FieldGroup>
              <FieldGroup label="Description">
                <TextInput
                  onChange={(event) => setForm((current) => ({ ...current, description: event.target.value }))}
                  value={form.description}
                />
              </FieldGroup>
              <FieldGroup label="Secret value">
                <TextArea
                  onChange={(event) => setForm((current) => ({ ...current, value: event.target.value }))}
                  required
                  value={form.value}
                />
              </FieldGroup>
              <Button type="submit" variant="primary">
                Encrypt and store
              </Button>
            </form>
          ) : (
            <EmptyState
              body="Your role can inspect metadata but cannot create new secrets."
              title="Write access disabled"
            />
          )}
        </Card>
      </div>

      <ConfirmDialog
        body={`Reveal ${secretToReveal?.key}. This action is explicitly audited.`}
        confirmLabel="Reveal secret"
        onCancel={() => setSecretToReveal(null)}
        onConfirm={() => void handleReveal()}
        open={secretToReveal !== null}
        title="Reveal secret value"
      />
      <ConfirmDialog
        body={`Archive ${secretToDelete?.key}. The secret metadata remains for history, but it will no longer be returned in normal list calls.`}
        confirmLabel="Archive secret"
        onCancel={() => setSecretToDelete(null)}
        onConfirm={() => void handleDelete()}
        open={secretToDelete !== null}
        title="Archive secret"
        tone="danger"
      />
    </div>
  );
}

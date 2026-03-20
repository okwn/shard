import { FormEvent, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { shardApi } from "../api/shard";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { EmptyState } from "../components/ui/EmptyState";
import { FieldGroup, TextArea } from "../components/ui/FormField";
import { LoadingBlock } from "../components/ui/LoadingBlock";
import { Notice } from "../components/ui/Notice";
import { PageHeader } from "../components/ui/PageHeader";
import { EnvironmentBadge } from "../components/ui/StatusBadge";
import { Table, TableEmpty } from "../components/ui/Table";
import { MaskedSecretValue } from "../features/secrets/MaskedSecretValue";
import { useAsyncData } from "../hooks/useAsyncData";
import { useOrganizationScope } from "../hooks/useOrganizationScope";
import { formatTimestamp } from "../lib/format";
import { can } from "../lib/rbac";

export function SecretDetailPage() {
  const navigate = useNavigate();
  const { projectId = "", environmentId = "", secretId = "" } = useParams();
  const { organizationId, membership } = useOrganizationScope();
  const [revealedValue, setRevealedValue] = useState<string | null>(null);
  const [rotationValue, setRotationValue] = useState("");
  const [rotateConfirm, setRotateConfirm] = useState(false);
  const [deleteConfirm, setDeleteConfirm] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const pageQuery = useAsyncData(
    async () => {
      const [environments, secrets] = await Promise.all([
        shardApi.listEnvironments(projectId),
        shardApi.listSecrets(environmentId)
      ]);
      const audit = can(membership?.role, "audit:view")
        ? await shardApi.listAudit(organizationId, 100)
        : { items: [] };

      return {
        environment: environments.items.find((entry) => entry.id === environmentId) ?? null,
        secret: secrets.items.find((entry) => entry.id === secretId) ?? null,
        audit: audit.items
      };
    },
    [environmentId, membership?.role, organizationId, projectId, secretId],
    Boolean(environmentId && organizationId && projectId && secretId)
  );

  const environment = pageQuery.data?.environment ?? null;
  const secret = pageQuery.data?.secret ?? null;
  const versionHistory = useMemo(
    () =>
      (pageQuery.data?.audit ?? [])
        .filter((entry) => entry.resource_id === secretId && entry.action.startsWith("secret."))
        .sort((left, right) => right.created_at.localeCompare(left.created_at)),
    [pageQuery.data, secretId]
  );

  async function handleReveal() {
    if (!secret) {
      return;
    }
    setError(null);
    try {
      const revealed = await shardApi.revealSecret(secret.id);
      setRevealedValue(revealed.value);
      setNotice(`${secret.key} revealed. Audit event recorded.`);
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to reveal secret");
    }
  }

  async function handleRotate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!rotationValue) {
      return;
    }
    setRotateConfirm(true);
  }

  async function confirmRotate() {
    if (!secret) {
      return;
    }
    setError(null);
    try {
      await shardApi.rotateSecret(secret.id, { value: rotationValue });
      setRotationValue("");
      setRotateConfirm(false);
      setRevealedValue(null);
      setNotice(`${secret.key} rotated to a new version.`);
      await pageQuery.reload();
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to rotate secret");
    }
  }

  async function confirmDelete() {
    if (!secret) {
      return;
    }
    setError(null);
    try {
      await shardApi.deleteSecret(secret.id);
      navigate(`/orgs/${organizationId}/projects/${projectId}/environments/${environmentId}/secrets`, { replace: true });
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Failed to archive secret");
    }
  }

  if (pageQuery.loading) {
    return <LoadingBlock label="Loading secret detail..." />;
  }

  if (pageQuery.error) {
    return <Notice message={pageQuery.error} tone="danger" />;
  }

  if (!secret) {
    return <EmptyState body="The secret could not be found in the selected environment." title="Secret not found" />;
  }

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Secret detail"
        title={secret.key}
        description="Use this screen for explicit reveal, rotation, and reviewing version-related audit activity."
      />
      {environment ? (
        <div className="inline-meta">
          <EnvironmentBadge environment={environment} />
          <span>Latest version v{secret.latest_version}</span>
        </div>
      ) : null}
      <Notice
        message={
          can(membership?.role, "audit:view")
            ? "Full immutable version listing is not yet exposed by the backend. The activity panel below is derived from audit logs until a dedicated endpoint exists."
            : "Your role cannot read audit logs. Version activity is therefore unavailable until a dedicated secret history endpoint exists."
        }
        tone="default"
      />
      {error ? <Notice message={error} tone="danger" /> : null}
      {notice ? <Notice message={notice} tone="success" /> : null}

      <div className="content-grid">
        <Card title="Current value">
          <div className="secret-detail-block">
            <MaskedSecretValue revealedValue={revealedValue} />
            <div className="inline-actions">
              {can(membership?.role, "secrets:reveal") ? (
                <Button onClick={() => void handleReveal()} type="button" variant="primary">
                  Reveal value
                </Button>
              ) : null}
              {can(membership?.role, "secrets:delete") ? (
                <Button onClick={() => setDeleteConfirm(true)} type="button" variant="ghost">
                  Archive secret
                </Button>
              ) : null}
            </div>
          </div>
        </Card>

        <Card title="Rotate secret">
          {can(membership?.role, "secrets:rotate") ? (
            <form className="form-stack" onSubmit={handleRotate}>
              <FieldGroup label="New secret value">
                <TextArea
                  onChange={(event) => setRotationValue(event.target.value)}
                  required
                  value={rotationValue}
                />
              </FieldGroup>
              <Button type="submit" variant="primary">
                Create new version
              </Button>
            </form>
          ) : (
            <EmptyState body="Your role can view metadata but cannot rotate secret values." title="Rotation disabled" />
          )}
        </Card>
      </div>

      {can(membership?.role, "audit:view") ? (
        <Card title="Observed version activity">
          <Table>
            <thead>
              <tr>
                <th>Action</th>
                <th>Version</th>
                <th>When</th>
                <th>Request</th>
              </tr>
            </thead>
            <tbody>
              {versionHistory.length === 0 ? (
                <TableEmpty colSpan={4}>No audit entries recorded for this secret yet.</TableEmpty>
              ) : (
                versionHistory.map((entry) => (
                  <tr key={entry.id}>
                    <td>{entry.action}</td>
                    <td>{String(entry.metadata.version ?? "-")}</td>
                    <td>{formatTimestamp(entry.created_at)}</td>
                    <td>{entry.request_id || "-"}</td>
                  </tr>
                ))
              )}
            </tbody>
          </Table>
        </Card>
      ) : null}

      <ConfirmDialog
        body={`Rotate ${secret.key}. This will create a new immutable secret version.`}
        confirmLabel="Rotate secret"
        onCancel={() => setRotateConfirm(false)}
        onConfirm={() => void confirmRotate()}
        open={rotateConfirm}
        title="Confirm rotation"
      />
      <ConfirmDialog
        body={`Archive ${secret.key}. This hides it from normal list responses.`}
        confirmLabel="Archive secret"
        onCancel={() => setDeleteConfirm(false)}
        onConfirm={() => void confirmDelete()}
        open={deleteConfirm}
        title="Archive secret"
        tone="danger"
      />
    </div>
  );
}

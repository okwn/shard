import { Card } from "../components/ui/Card";
import { PageHeader } from "../components/ui/PageHeader";
import { RoleBadge } from "../components/ui/StatusBadge";
import { useAuth } from "../hooks/useAuth";
import { formatTimestamp } from "../lib/format";

export function SettingsPage() {
  const { session, memberships } = useAuth();

  return (
    <div className="page-stack">
      <PageHeader
        eyebrow="Settings"
        title="Account"
        description="Basic account details and current memberships for the SHARD MVP."
      />

      <div className="content-grid">
        <Card title="Profile">
          <dl className="detail-list">
            <div>
              <dt>Name</dt>
              <dd>{session?.user.full_name ?? "-"}</dd>
            </div>
            <div>
              <dt>Email</dt>
              <dd>{session?.user.email ?? "-"}</dd>
            </div>
            <div>
              <dt>Created</dt>
              <dd>{formatTimestamp(session?.user.created_at)}</dd>
            </div>
          </dl>
        </Card>

        <Card title="Memberships">
          <div className="list-stack">
            {memberships.map((membership) => (
              <div className="list-item" key={membership.id}>
                <div className="list-item-main">
                  <strong>{membership.organization_name}</strong>
                  <span>{membership.organization_slug}</span>
                </div>
                <RoleBadge role={membership.role} />
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}

import type { PropsWithChildren } from "react";
import { NavLink, useNavigate, useParams } from "react-router-dom";
import { RoleBadge } from "../../components/ui/StatusBadge";
import { useAuth } from "../../hooks/useAuth";
import { can } from "../../lib/rbac";

export function AppShell({ children }: PropsWithChildren) {
  const navigate = useNavigate();
  const params = useParams();
  const { memberships, preferredOrgId, setPreferredOrgId, session, logout } = useAuth();
  const currentOrgId = params.orgId ?? preferredOrgId ?? memberships[0]?.organization_id ?? "";
  const activeMembership = memberships.find((membership) => membership.organization_id === currentOrgId) ?? memberships[0];

  const navItems = currentOrgId
    ? [
        { to: `/orgs/${currentOrgId}`, label: "Dashboard", end: true },
        { to: `/orgs/${currentOrgId}/members`, label: "Members" },
        { to: `/orgs/${currentOrgId}/projects`, label: "Projects" },
        ...(can(activeMembership?.role, "tokens:view") ? [{ to: `/orgs/${currentOrgId}/tokens`, label: "Tokens" }] : []),
        ...(can(activeMembership?.role, "audit:view") ? [{ to: `/orgs/${currentOrgId}/audit`, label: "Audit" }] : []),
        { to: "/settings", label: "Settings" }
      ]
    : [{ to: "/dashboard", label: "Dashboard", end: true }, { to: "/settings", label: "Settings" }];

  return (
    <div className="workspace-layout">
      <aside className="workspace-sidebar">
        <div className="sidebar-top">
          <div className="brand-block">
            <p className="eyebrow">SHARD</p>
            <h2>{session?.user.full_name}</h2>
            <p className="sidebar-copy">{session?.user.email}</p>
          </div>

          <div className="scope-switcher">
            <span className="sidebar-label">Organizations</span>
            <div className="scope-list">
              {memberships.map((membership) => (
                <button
                  className={`scope-button ${membership.organization_id === currentOrgId ? "scope-button-active" : ""}`}
                  key={membership.id}
                  onClick={() => {
                    setPreferredOrgId(membership.organization_id);
                    navigate(`/orgs/${membership.organization_id}`);
                  }}
                  type="button"
                >
                  <span>{membership.organization_name}</span>
                  <RoleBadge role={membership.role} />
                </button>
              ))}
            </div>
          </div>

          <nav className="sidebar-nav">
            {navItems.map((item) => (
              <NavLink
                className={({ isActive }) => `nav-link ${isActive ? "nav-link-active" : ""}`}
                end={item.end}
                key={item.to}
                to={item.to}
              >
                {item.label}
              </NavLink>
            ))}
          </nav>
        </div>

        <div className="sidebar-bottom">
          {activeMembership ? (
            <div className="sidebar-footnote">
              <span className="sidebar-label">Current role</span>
              <RoleBadge role={activeMembership.role} />
            </div>
          ) : null}
          <button className="button button-ghost button-block" onClick={() => void logout()} type="button">
            Sign out
          </button>
        </div>
      </aside>

      <main className="workspace-main">{children}</main>
    </div>
  );
}

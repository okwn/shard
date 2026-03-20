import { Navigate, Outlet, Route, Routes } from "react-router-dom";
import { ProtectedRoute, PublicOnlyRoute } from "../features/auth/guards";
import { AppShell } from "../features/layout/AppShell";
import { AuditLogPage } from "../pages/AuditLogPage";
import { DashboardPage } from "../pages/DashboardPage";
import { EnvironmentsPage } from "../pages/EnvironmentsPage";
import { LoginPage } from "../pages/LoginPage";
import { OrganizationsPage } from "../pages/OrganizationsPage";
import { ProjectsPage } from "../pages/ProjectsPage";
import { RegisterPage } from "../pages/RegisterPage";
import { SecretDetailPage } from "../pages/SecretDetailPage";
import { SecretsPage } from "../pages/SecretsPage";
import { SettingsPage } from "../pages/SettingsPage";
import { TokensPage } from "../pages/TokensPage";

function ShellLayout() {
  return (
    <AppShell>
      <Outlet />
    </AppShell>
  );
}

export function AppRouter() {
  return (
    <Routes>
      <Route element={<PublicOnlyRoute />}>
        <Route element={<LoginPage />} path="/login" />
        <Route element={<RegisterPage />} path="/register" />
      </Route>

      <Route element={<ProtectedRoute />}>
        <Route element={<ShellLayout />}>
          <Route element={<Navigate replace to="/dashboard" />} index />
          <Route element={<DashboardPage />} path="/dashboard" />
          <Route element={<DashboardPage />} path="/orgs/:orgId" />
          <Route element={<OrganizationsPage />} path="/orgs/:orgId/members" />
          <Route element={<ProjectsPage />} path="/orgs/:orgId/projects" />
          <Route element={<EnvironmentsPage />} path="/orgs/:orgId/projects/:projectId/environments" />
          <Route element={<SecretsPage />} path="/orgs/:orgId/projects/:projectId/environments/:environmentId/secrets" />
          <Route
            element={<SecretDetailPage />}
            path="/orgs/:orgId/projects/:projectId/environments/:environmentId/secrets/:secretId"
          />
          <Route element={<TokensPage />} path="/orgs/:orgId/tokens" />
          <Route element={<AuditLogPage />} path="/orgs/:orgId/audit" />
          <Route element={<SettingsPage />} path="/settings" />
        </Route>
      </Route>

      <Route element={<Navigate replace to="/dashboard" />} path="*" />
    </Routes>
  );
}

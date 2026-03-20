import { Navigate, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "./AuthProvider";

export function ProtectedRoute() {
  const { bootstrapping, isAuthenticated } = useAuth();
  const location = useLocation();

  if (bootstrapping) {
    return <div className="screen-state">Loading SHARD...</div>;
  }

  if (!isAuthenticated) {
    return <Navigate replace state={{ from: location }} to="/login" />;
  }

  return <Outlet />;
}

export function PublicOnlyRoute() {
  const { bootstrapping, isAuthenticated, preferredOrgId } = useAuth();

  if (bootstrapping) {
    return <div className="screen-state">Loading SHARD...</div>;
  }

  if (isAuthenticated) {
    return <Navigate replace to={preferredOrgId ? `/orgs/${preferredOrgId}` : "/dashboard"} />;
  }

  return <Outlet />;
}

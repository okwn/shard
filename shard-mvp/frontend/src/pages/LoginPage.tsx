import { FormEvent, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { Button } from "../components/ui/Button";
import { FieldGroup, TextInput } from "../components/ui/FormField";
import { Notice } from "../components/ui/Notice";
import { AuthLayout } from "../features/layout/AuthLayout";
import { useAuth } from "../hooks/useAuth";

export function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { login, preferredOrgId } = useAuth();
  const [form, setForm] = useState({ email: "", password: "" });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError(null);

    try {
      const session = await login(form);
      const fallback = session.memberships[0]?.organization_id
        ? `/orgs/${session.memberships[0].organization_id}`
        : "/dashboard";
      const redirectTo = (location.state as { from?: { pathname?: string } } | null)?.from?.pathname;
      navigate(redirectTo ?? (preferredOrgId ? `/orgs/${preferredOrgId}` : fallback), { replace: true });
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Login failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthLayout>
      <div className="auth-card">
        <div className="auth-card-header">
          <h2>Sign in</h2>
          <p>Access your organizations, secrets, tokens, and audit history.</p>
        </div>
        {error ? <Notice message={error} tone="danger" /> : null}
        <form className="form-stack" onSubmit={handleSubmit}>
          <FieldGroup label="Email">
            <TextInput
              autoComplete="email"
              onChange={(event) => setForm((current) => ({ ...current, email: event.target.value }))}
              required
              type="email"
              value={form.email}
            />
          </FieldGroup>
          <FieldGroup label="Password">
            <TextInput
              autoComplete="current-password"
              onChange={(event) => setForm((current) => ({ ...current, password: event.target.value }))}
              required
              type="password"
              value={form.password}
            />
          </FieldGroup>
          <Button block disabled={submitting} type="submit" variant="primary">
            {submitting ? "Signing in..." : "Sign in"}
          </Button>
        </form>
        <p className="auth-switch-copy">
          Need an account? <Link to="/register">Create one</Link>
        </p>
      </div>
    </AuthLayout>
  );
}

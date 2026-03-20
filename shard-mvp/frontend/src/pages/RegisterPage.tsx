import { FormEvent, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Button } from "../components/ui/Button";
import { FieldGroup, TextInput } from "../components/ui/FormField";
import { Notice } from "../components/ui/Notice";
import { AuthLayout } from "../features/layout/AuthLayout";
import { useAuth } from "../hooks/useAuth";

export function RegisterPage() {
  const navigate = useNavigate();
  const { register } = useAuth();
  const [form, setForm] = useState({
    full_name: "",
    email: "",
    password: ""
  });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError(null);

    try {
      const session = await register(form);
      navigate(session.memberships[0]?.organization_id ? `/orgs/${session.memberships[0].organization_id}` : "/dashboard", {
        replace: true
      });
    } catch (nextError) {
      setError(nextError instanceof Error ? nextError.message : "Registration failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthLayout>
      <div className="auth-card">
        <div className="auth-card-header">
          <h2>Create account</h2>
          <p>Start with a user identity, then create or join organizations from the dashboard.</p>
        </div>
        {error ? <Notice message={error} tone="danger" /> : null}
        <form className="form-stack" onSubmit={handleSubmit}>
          <FieldGroup label="Full name">
            <TextInput
              autoComplete="name"
              onChange={(event) => setForm((current) => ({ ...current, full_name: event.target.value }))}
              required
              value={form.full_name}
            />
          </FieldGroup>
          <FieldGroup label="Email">
            <TextInput
              autoComplete="email"
              onChange={(event) => setForm((current) => ({ ...current, email: event.target.value }))}
              required
              type="email"
              value={form.email}
            />
          </FieldGroup>
          <FieldGroup hint="Minimum 12 characters." label="Password">
            <TextInput
              autoComplete="new-password"
              minLength={12}
              onChange={(event) => setForm((current) => ({ ...current, password: event.target.value }))}
              required
              type="password"
              value={form.password}
            />
          </FieldGroup>
          <Button block disabled={submitting} type="submit" variant="primary">
            {submitting ? "Creating account..." : "Create account"}
          </Button>
        </form>
        <p className="auth-switch-copy">
          Already have an account? <Link to="/login">Sign in</Link>
        </p>
      </div>
    </AuthLayout>
  );
}

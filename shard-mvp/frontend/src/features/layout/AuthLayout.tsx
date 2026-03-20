import type { PropsWithChildren } from "react";

export function AuthLayout({ children }: PropsWithChildren) {
  return (
    <div className="auth-layout">
      <section className="auth-marketing">
        <p className="eyebrow">SHARD</p>
        <h1>Secure secrets delivery for teams that need auditability.</h1>
        <p>
          Manage environment variables, API keys, and service tokens with clear scope boundaries, versioned rotation,
          and explicit reveal controls.
        </p>
      </section>
      <section className="auth-panel">{children}</section>
    </div>
  );
}

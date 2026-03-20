# SHARD MVP Frontend

This frontend is the operator dashboard for the SHARD MVP. It is built with React, TypeScript, and Vite, and it is intended to behave like a real internal platform surface rather than a mock landing page.

## Structure

```text
src/
|- app/         # router and app bootstrap
|- api/         # typed API client and endpoint wrappers
|- components/  # reusable UI primitives
|- features/    # auth, layout, and secret-specific UI behavior
|- hooks/       # auth and async loading hooks
|- lib/         # formatting, RBAC helpers, local storage helpers
|- pages/       # routed screens
|- styles/      # global application stylesheet
`- types/       # API and domain types
```

## Routes

- `/login`
- `/register`
- `/dashboard`
- `/orgs/:orgId`
- `/orgs/:orgId/members`
- `/orgs/:orgId/projects`
- `/orgs/:orgId/projects/:projectId/environments`
- `/orgs/:orgId/projects/:projectId/environments/:environmentId/secrets`
- `/orgs/:orgId/projects/:projectId/environments/:environmentId/secrets/:secretId`
- `/orgs/:orgId/tokens`
- `/orgs/:orgId/audit`
- `/settings`

## Notes

- Auth bootstrap is handled with refresh-token session recovery in `features/auth/AuthProvider.tsx`.
- UI RBAC mirrors backend policy through `lib/rbac.ts`, but backend authorization remains authoritative.
- Secret values are masked by default and require explicit reveal actions.
- Secret detail does not invent version history. Until the backend exposes a dedicated secret versions endpoint, the page derives observed version activity from audit log records and labels that limitation explicitly.
- The frontend expects the current backend JSON shape, including the backend-side improvements made to response tagging and audit metadata serialization.

## Local run

1. Copy `frontend/.env.example` to `frontend/.env` if needed.
2. Install dependencies with `npm install`.
3. Run `npm run dev`.

The default API target is `http://localhost:8080`.

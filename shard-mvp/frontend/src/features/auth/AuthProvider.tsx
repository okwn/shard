import {
  createContext,
  PropsWithChildren,
  startTransition,
  useContext,
  useEffect,
  useEffectEvent,
  useMemo,
  useState
} from "react";
import { apiClient } from "../../api/client";
import { shardApi } from "../../api/shard";
import { clearPreferredOrgId, readPreferredOrgId, writePreferredOrgId } from "../../lib/storage";
import type { Membership, Session } from "../../types/api";

type AuthContextValue = {
  bootstrapping: boolean;
  isAuthenticated: boolean;
  session: Session | null;
  memberships: Membership[];
  preferredOrgId: string | null;
  login: (input: { email: string; password: string }) => Promise<Session>;
  register: (input: { email: string; password: string; full_name: string }) => Promise<Session>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
  setPreferredOrgId: (organizationId: string) => void;
};

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: PropsWithChildren) {
  const [bootstrapping, setBootstrapping] = useState(true);
  const [session, setSession] = useState<Session | null>(null);
  const [preferredOrgId, setPreferredOrgIdState] = useState<string | null>(() => readPreferredOrgId());

  const applySession = useEffectEvent((nextSession: Session | null) => {
    startTransition(() => {
      setSession(nextSession);
    });
    apiClient.setAccessToken(nextSession?.access_token ?? null);

    if (!nextSession) {
      clearPreferredOrgId();
      setPreferredOrgIdState(null);
      return;
    }

    const nextPreferred =
      nextSession.memberships.find((membership) => membership.organization_id === preferredOrgId)?.organization_id ??
      nextSession.memberships[0]?.organization_id ??
      null;

    if (nextPreferred) {
      writePreferredOrgId(nextPreferred);
      setPreferredOrgIdState(nextPreferred);
    } else {
      clearPreferredOrgId();
      setPreferredOrgIdState(null);
    }
  });

  const bootstrap = useEffectEvent(async () => {
    setBootstrapping(true);
    try {
      const refreshed = await shardApi.refresh();
      applySession(refreshed);
    } catch {
      applySession(null);
    } finally {
      setBootstrapping(false);
    }
  });

  useEffect(() => {
    void bootstrap();
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      bootstrapping,
      isAuthenticated: session !== null,
      session,
      memberships: session?.memberships ?? [],
      preferredOrgId,
      async login(input) {
        const nextSession = await shardApi.login(input);
        applySession(nextSession);
        return nextSession;
      },
      async register(input) {
        const nextSession = await shardApi.register(input);
        applySession(nextSession);
        return nextSession;
      },
      async logout() {
        try {
          await shardApi.logout();
        } finally {
          applySession(null);
        }
      },
      async refreshSession() {
        const nextSession = await shardApi.refresh();
        applySession(nextSession);
      },
      setPreferredOrgId(organizationId: string) {
        writePreferredOrgId(organizationId);
        setPreferredOrgIdState(organizationId);
      }
    }),
    [applySession, bootstrapping, preferredOrgId, session]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return context;
}

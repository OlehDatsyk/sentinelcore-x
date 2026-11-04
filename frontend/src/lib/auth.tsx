import { useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, type ReactNode } from "react";
import { api, ApiError } from "./api";
import { setDisplayTimezone } from "./format";
import type { Me } from "./types";

interface AuthValue {
  me: Me | null;
  loading: boolean;
  setMe: (me: Me) => void;
  refresh: () => Promise<unknown>;
  signOut: () => Promise<void>;
  canWrite: boolean;
  isAdmin: boolean;
}
const AuthContext = createContext<AuthValue | null>(null);

/** Drop every cached record from the previous session. The "me" query stays, as a mounted observer holds it. */
function resetSession(client: QueryClient, value: Me | null) {
  client.removeQueries({ predicate: (query) => query.queryKey[0] !== "me" });
  client.setQueryData(["me"], value);
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient();
  const query = useQuery<Me | null>({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await api<Me>("/auth/me");
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) return null;
        throw error;
      }
    },
    staleTime: 60_000,
    retry: false,
  });

  useEffect(() => {
    // Any API call that hits an expired session clears cached data and returns to sign-in.
    const onLost = () => resetSession(client, null);
    window.addEventListener("sc:session-lost", onLost);
    return () => window.removeEventListener("sc:session-lost", onLost);
  }, [client]);

  const me = query.data ?? null;
  if (me) setDisplayTimezone(me.workspace.timezone);

  const setMe = useCallback((value: Me) => resetSession(client, value), [client]);
  const signOut = useCallback(async () => {
    try { await api("/auth/logout", { method: "POST" }); } finally { resetSession(client, null); }
  }, [client]);

  const value = useMemo<AuthValue>(() => ({
    me, loading: query.isLoading, setMe, refresh: query.refetch, signOut,
    canWrite: !!me && me.user.role !== "viewer", isAdmin: !!me && ["owner", "admin"].includes(me.user.role),
  }), [me, query.isLoading, query.refetch, setMe, signOut]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}

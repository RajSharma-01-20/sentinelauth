import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, setAccessToken, setUnauthorizedHandler } from "./api";

export interface Claims {
  iss: string; aud: string; sub: string; tid: string; role: "Admin" | "Auditor" | "Employee";
  jti: string; iat: number; exp: number;
  email: string; name: string; tenant_slug: string; tenant_name: string;
}

function b64urlDecode(s: string): string {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
}

/** SECURITY: decoding is for display only. The browser cannot verify the
 *  signature (it has no key) and must never make trust decisions from it;
 *  the server re-verifies every token on every request. */
export function decodeJwt(token: string): { header: Record<string, unknown>; claims: Claims } {
  const [h, p] = token.split(".");
  return { header: JSON.parse(b64urlDecode(h)), claims: JSON.parse(b64urlDecode(p)) };
}

interface SessionValue {
  token: string | null;
  claims: Claims | null;
  header: Record<string, unknown> | null;
  notice: string | null;
  signIn: (tenant: string, email: string, password: string) => Promise<void>;
  signOut: () => void;
  revoke: () => Promise<void>;
}

const Ctx = createContext<SessionValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const decoded = useMemo(() => (token ? decodeJwt(token) : null), [token]);

  const clear = useCallback((message: string | null = null) => {
    setAccessToken(null);
    setToken(null);
    setNotice(message);
  }, []);

  // Any 401 from an authenticated call (revoked, expired, user suspended) ends the session.
  useEffect(() => {
    setUnauthorizedHandler(() => clear("Your session is no longer valid. Sign in again."));
    return () => setUnauthorizedHandler(null);
  }, [clear]);

  // Sign out locally the moment the token expires.
  useEffect(() => {
    if (!decoded) return;
    const ms = Math.max(decoded.claims.exp * 1000 - Date.now(), 0);
    const id = setTimeout(() => clear("Your session expired. Sign in again."), ms);
    return () => clearTimeout(id);
  }, [decoded, clear]);

  const signIn = useCallback(async (tenant: string, email: string, password: string) => {
    const res = await api<{ access_token: string }>("/api/auth/token", {
      method: "POST",
      body: JSON.stringify({ tenant, email, password }),
    });
    setAccessToken(res.access_token);
    setToken(res.access_token);
    setNotice(null);
  }, []);

  const revoke = useCallback(async () => {
    await api("/api/auth/revoke", { method: "POST" });
    clear("Session revoked. That token can no longer be used.");
  }, [clear]);

  const value: SessionValue = {
    token, notice, signIn, revoke,
    claims: decoded?.claims ?? null,
    header: decoded?.header ?? null,
    signOut: () => clear(null),
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession(): SessionValue {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession must be used inside <SessionProvider>");
  return v;
}

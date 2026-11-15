import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, setAccessToken, setUnauthorizedHandler } from "./api";

export interface Claims {
  iss: string; aud: string; sub: string; tid: string; role: "Admin" | "Auditor" | "Employee";
  jti: string; iat: number; exp: number;
  email: string; name: string; tenant_slug: string; tenant_name: string;
  token_use?: string; scope?: string;
}

export interface IdTokenClaims {
  iss: string; aud: string; sub: string; exp: number; iat: number;
  auth_time: number; nonce: string; token_use?: string;
  email: string; name: string; tenant_slug: string; tenant_name: string;
}

export interface JwtHeader {
  alg: string;
  kid?: string;
  typ?: string;
  [key: string]: unknown;
}

function b64urlDecode(s: string): string {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
}

/** SECURITY: decoding is for display only. The browser cannot verify the
 *  signature (it has no private key) and must never make trust decisions from it;
 *  the server re-verifies every token on every request. */
export function decodeJwt<T = Claims>(token: string): { header: JwtHeader; claims: T } {
  const [h, p] = token.split(".");
  return {
    header: JSON.parse(b64urlDecode(h)) as JwtHeader,
    claims: JSON.parse(b64urlDecode(p)) as T,
  };
}

function randomString(length: number): string {
  const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
  const bytes = new Uint8Array(length);
  window.crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => charset[b % charset.length])
    .join("");
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256Base64Url(str: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(str);
  const hashBuffer = await window.crypto.subtle.digest("SHA-256", data);
  return base64UrlEncode(new Uint8Array(hashBuffer));
}

interface SessionValue {
  token: string | null;
  idToken: string | null;
  claims: Claims | null;
  header: JwtHeader | null;
  idTokenClaims: IdTokenClaims | null;
  idTokenHeader: JwtHeader | null;
  notice: string | null;
  startLogin: (tenant: string) => Promise<void>;
  handleCallback: (code: string, state: string) => Promise<void>;
  signOut: () => void;
  revoke: () => Promise<void>;
}

const Ctx = createContext<SessionValue | null>(null);

export const OIDC_CLIENT_ID = "sentinelauth-console";

export function SessionProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(null);
  const [idToken, setIdToken] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const decodedAccess = useMemo(() => (token ? decodeJwt<Claims>(token) : null), [token]);
  const decodedId = useMemo(() => (idToken ? decodeJwt<IdTokenClaims>(idToken) : null), [idToken]);

  const clear = useCallback((message: string | null = null) => {
    setAccessToken(null);
    setToken(null);
    setIdToken(null);
    setNotice(message);
  }, []);

  // Any 401 from an authenticated call (revoked, expired, user suspended) ends the session.
  useEffect(() => {
    setUnauthorizedHandler(() => clear("Your session is no longer valid. Sign in again."));
    return () => setUnauthorizedHandler(null);
  }, [clear]);

  // Sign out locally the moment the access token expires.
  useEffect(() => {
    if (!decodedAccess) return;
    const ms = Math.max(decodedAccess.claims.exp * 1000 - Date.now(), 0);
    const id = setTimeout(() => clear("Your session expired. Sign in again."), ms);
    return () => clearTimeout(id);
  }, [decodedAccess, clear]);

  const startLogin = useCallback(async (tenant: string) => {
    const cleanTenant = tenant.trim().toLowerCase();
    if (!cleanTenant) throw new Error("Please enter a tenant ID.");

    // Generate cryptographic PKCE verifier (64 chars) and challenge
    const verifier = randomString(64);
    const challenge = await sha256Base64Url(verifier);
    const state = randomString(32);
    const nonce = randomString(32);

    // Store in sessionStorage ONLY for the redirect round-trip
    sessionStorage.setItem("oidc_verifier", verifier);
    sessionStorage.setItem("oidc_state", state);
    sessionStorage.setItem("oidc_nonce", nonce);

    const redirectUri = `${window.location.origin}/callback`;
    const params = new URLSearchParams({
      response_type: "code",
      client_id: OIDC_CLIENT_ID,
      redirect_uri: redirectUri,
      scope: "openid profile email",
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: "S256",
      tenant: cleanTenant,
    });

    window.location.href = `/oauth2/authorize?${params.toString()}`;
  }, []);

  const handleCallback = useCallback(async (code: string, state: string) => {
    const storedState = sessionStorage.getItem("oidc_state");
    const verifier = sessionStorage.getItem("oidc_verifier");
    const nonce = sessionStorage.getItem("oidc_nonce");

    // Clean up single-use storage immediately
    sessionStorage.removeItem("oidc_state");
    sessionStorage.removeItem("oidc_verifier");
    sessionStorage.removeItem("oidc_nonce");

    if (!storedState || state !== storedState) {
      throw new Error("State mismatch detected. Potential CSRF attack prevented.");
    }
    if (!verifier || !nonce) {
      throw new Error("Missing PKCE verifier or nonce in session. Please sign in again.");
    }

    const redirectUri = `${window.location.origin}/callback`;
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: OIDC_CLIENT_ID,
      code_verifier: verifier,
    });

    const res = await fetch("/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });

    if (!res.ok) {
      const errData = (await res.json().catch(() => null)) as { error_description?: string; error?: string } | null;
      throw new Error(errData?.error_description || errData?.error || "Token exchange failed.");
    }

    const data = (await res.json()) as { access_token: string; id_token: string };

    // Validate ID token client-side (nonce, aud)
    const parsedId = decodeJwt<IdTokenClaims>(data.id_token);
    if (parsedId.claims.nonce !== nonce) {
      throw new Error("ID token nonce mismatch. Authentication rejected.");
    }
    if (parsedId.claims.aud !== OIDC_CLIENT_ID) {
      throw new Error("ID token audience mismatch.");
    }

    // Store tokens strictly in memory
    setAccessToken(data.access_token);
    setToken(data.access_token);
    setIdToken(data.id_token);
    setNotice(null);
  }, []);

  const revoke = useCallback(async () => {
    await api("/api/auth/revoke", { method: "POST" });
    clear("Session revoked. That token can no longer be used.");
  }, [clear]);

  const value: SessionValue = {
    token,
    idToken,
    notice,
    startLogin,
    handleCallback,
    revoke,
    claims: decodedAccess?.claims ?? null,
    header: decodedAccess?.header ?? null,
    idTokenClaims: decodedId?.claims ?? null,
    idTokenHeader: decodedId?.header ?? null,
    signOut: () => clear(null),
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession(): SessionValue {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession must be used inside <SessionProvider>");
  return v;
}

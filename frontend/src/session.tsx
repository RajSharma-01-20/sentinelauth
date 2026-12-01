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

function b64urlBytes(s: string): ArrayBuffer {
  const bin = b64urlDecodeBytes(s);
  const buffer = new ArrayBuffer(bin.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return buffer;
}

function b64urlDecodeBytes(s: string): string {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  return atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
}

async function verifyIdToken(token: string, expectedNonce: string): Promise<IdTokenClaims> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Malformed ID token.");
  const { header, claims } = decodeJwt<IdTokenClaims>(token);
  if (header.alg !== "RS256" || !header.kid) throw new Error("Unsupported ID token signature.");
  if (claims.iss !== window.location.origin) throw new Error("ID token issuer mismatch.");
  if (claims.aud !== OIDC_CLIENT_ID) throw new Error("ID token audience mismatch.");
  if (claims.nonce !== expectedNonce) throw new Error("ID token nonce mismatch. Authentication rejected.");
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(claims.exp) || claims.exp <= now || !Number.isFinite(claims.iat) || claims.iat > now + 60) {
    throw new Error("ID token is expired or has an invalid issue time.");
  }

  const response = await fetch("/.well-known/jwks.json", { cache: "no-store" });
  if (!response.ok) throw new Error("Could not load the signing keys.");
  const data = (await response.json()) as { keys?: JsonWebKey[] };
  const jwk = data.keys?.find((key) => (key as JsonWebKey & { kid?: string }).kid === header.kid && key.kty === "RSA");
  if (!jwk) throw new Error("ID token signing key was not found.");

  const key = await window.crypto.subtle.importKey(
    "jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"],
  );
  const valid = await window.crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5", key, b64urlBytes(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
  );
  if (!valid) throw new Error("ID token signature is invalid.");
  return claims;
}

/** Access-token decoding is for display only; API authorization is enforced by
 *  the server. The ID token is separately signature-verified in verifyIdToken. */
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
      scope: "openid profile email roles",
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

    // Verify the ID token signature and protocol claims before accepting the login.
    await verifyIdToken(data.id_token, nonce);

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

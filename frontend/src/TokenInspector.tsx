import { useState, type ReactNode } from "react";
import { Check, Copy, Eye, EyeOff } from "lucide-react";
import { useSession } from "./session";
import { ConfirmButton, PageHeader, Panel, RoleBadge, formatDateTime, useNow } from "./ui";

function CopyButton({ value, label }: { value: string; label: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      className="ml-2 inline-flex h-6 w-6 items-center justify-center rounded text-slate-400 hover:bg-slate-700 hover:text-slate-100"
      onClick={async () => {
        await navigator.clipboard.writeText(value);
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      }}
    >
      {done ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
    </button>
  );
}

const mmss = (ms: number) => {
  const s = Math.max(Math.ceil(ms / 1000), 0);
  return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
};

export default function TokenInspector() {
  const { token, idToken, claims, header, idTokenClaims, idTokenHeader, revoke } = useSession();
  const now = useNow(1000);
  const [revealAccess, setRevealAccess] = useState(false);
  const [revealId, setRevealId] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!token || !claims) return null;

  const totalMs = (claims.exp - claims.iat) * 1000;
  const remainingMs = claims.exp * 1000 - now;
  const fraction = Math.min(Math.max(remainingMs / totalMs, 0), 1);
  const railColor = fraction > 0.5 ? "bg-sky-400" : fraction > 0.2 ? "bg-amber-400" : "bg-red-500";
  const [hA, pA, sA] = token.split(".");
  const [hI, pI, sI] = idToken ? idToken.split(".") : ["", "", ""];

  const accessRows: { claim: string; meaning: string; value: ReactNode }[] = [
    { claim: "sub", meaning: "User ID", value: claims.sub },
    { claim: "tid", meaning: "Tenant ID", value: claims.tid },
    { claim: "role", meaning: "Role", value: <RoleBadge role={claims.role} /> },
    { claim: "jti", meaning: "Token ID, used for revocation", value: <>{claims.jti}<CopyButton value={claims.jti} label="Copy token ID" /></> },
    { claim: "iss", meaning: "Issuer", value: claims.iss },
    { claim: "aud", meaning: "Audience (API Resource)", value: claims.aud },
    { claim: "token_use", meaning: "Token type", value: "access" },
    { claim: "iat", meaning: "Issued at", value: formatDateTime(claims.iat * 1000) },
    { claim: "exp", meaning: "Expires at", value: formatDateTime(claims.exp * 1000) },
  ];

  const idRows: { claim: string; meaning: string; value: ReactNode }[] = idTokenClaims
    ? [
        { claim: "sub", meaning: "Subject (User ID)", value: idTokenClaims.sub },
        { claim: "aud", meaning: "Audience (OAuth Client ID)", value: idTokenClaims.aud },
        { claim: "nonce", meaning: "Client Nonce", value: idTokenClaims.nonce },
        { claim: "auth_time", meaning: "Authentication time", value: formatDateTime(idTokenClaims.auth_time * 1000) },
        { claim: "iss", meaning: "Issuer", value: idTokenClaims.iss },
        { claim: "token_use", meaning: "Token type", value: "id" },
        { claim: "exp", meaning: "Expires at", value: formatDateTime(idTokenClaims.exp * 1000) },
      ]
    : [];

  return (
    <div className="mx-auto w-full max-w-4xl space-y-6">
      <PageHeader title="Token inspector">
        Inspect the signed credentials issued for this session. The ID token signature and OIDC claims are checked against this provider’s JWKS before sign-in completes.
      </PageHeader>

      {/* Access Token Countdown */}
      <Panel className="p-4">
        <div className="flex items-baseline justify-between">
          <span className="text-slate-400">Access token remaining lifetime</span>
          <span className={`font-mono text-2xl font-medium tabular-nums ${fraction > 0.2 ? "text-slate-100" : "text-red-300"}`} role="timer" aria-live="off">
            {mmss(remainingMs)}
          </span>
        </div>
        <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-slate-700" aria-hidden>
          <div className={`h-full ${railColor} motion-safe:transition-[width] motion-safe:duration-1000 motion-safe:ease-linear`} style={{ width: `${fraction * 100}%` }} />
        </div>
        <p className="mt-2 text-xs text-slate-400">Expires {formatDateTime(claims.exp * 1000)}. Automatic sign-out occurs at expiration.</p>
      </Panel>

      {/* Access Token Details */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-100">Access token (RS256)</h2>
          <span className="font-mono text-xs text-sky-400">aud: {claims.aud}</span>
        </div>

        <Panel title="Decoded access token claims">
          <div className="border-b border-slate-700 px-4 py-2.5 font-mono text-xs text-slate-400 flex items-center justify-between">
            <span>header: {JSON.stringify(header)}</span>
            <span className="text-sky-300">kid: {header?.kid ? `${header.kid.slice(0, 16)}...` : "none"}</span>
          </div>
          <dl className="divide-y divide-slate-700/70">
            {accessRows.map((r) => (
              <div key={r.claim} className="grid grid-cols-[80px_200px_minmax(0,1fr)] items-center gap-3 px-4 py-2">
                <dt className="font-mono text-slate-400">{r.claim}</dt>
                <dd className="text-slate-400">{r.meaning}</dd>
                <dd className="break-all font-mono text-slate-100">{r.value}</dd>
              </div>
            ))}
          </dl>
        </Panel>

        <Panel title="Encoded access token">
          <div className="p-4">
            <p className="break-all font-mono text-xs leading-relaxed">
              {revealAccess ? (
                <>
                  <span className="text-sky-300">{hA}</span>.<span className="text-slate-200">{pA}</span>.<span className="text-slate-500">{sA}</span>
                </>
              ) : (
                <span className="text-slate-500">{hA.slice(0, 12)}{"•".repeat(48)}</span>
              )}
            </p>
            <div className="mt-3 flex items-center gap-2">
              <button type="button" onClick={() => setRevealAccess((v) => !v)} className="inline-flex h-8 items-center gap-1.5 rounded border border-slate-600 px-3 font-medium text-slate-200 hover:bg-slate-700/60 text-xs">
                {revealAccess ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                {revealAccess ? "Hide token" : "Show token"}
              </button>
              <button type="button" onClick={() => navigator.clipboard.writeText(token)} className="inline-flex h-8 items-center gap-1.5 rounded border border-slate-600 px-3 font-medium text-slate-200 hover:bg-slate-700/60 text-xs">
                <Copy className="h-3.5 w-3.5" />
                Copy token
              </button>
            </div>
          </div>
        </Panel>
      </div>

      {/* ID Token Details */}
      {idToken && idTokenClaims && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-100">ID token (OIDC / RS256)</h2>
            <span className="font-mono text-xs text-emerald-400">aud: {idTokenClaims.aud}</span>
          </div>

          <Panel title="Decoded ID token claims">
            <div className="border-b border-slate-700 px-4 py-2.5 font-mono text-xs text-slate-400 flex items-center justify-between">
              <span>header: {JSON.stringify(idTokenHeader)}</span>
              <span className="text-emerald-300">kid: {idTokenHeader?.kid ? `${idTokenHeader.kid.slice(0, 16)}...` : "none"}</span>
            </div>
            <dl className="divide-y divide-slate-700/70">
              {idRows.map((r) => (
                <div key={r.claim} className="grid grid-cols-[80px_200px_minmax(0,1fr)] items-center gap-3 px-4 py-2">
                  <dt className="font-mono text-slate-400">{r.claim}</dt>
                  <dd className="text-slate-400">{r.meaning}</dd>
                  <dd className="break-all font-mono text-slate-100">{r.value}</dd>
                </div>
              ))}
            </dl>
          </Panel>

          <Panel title="Encoded ID token">
            <div className="p-4">
              <p className="break-all font-mono text-xs leading-relaxed">
                {revealId ? (
                  <>
                    <span className="text-emerald-300">{hI}</span>.<span className="text-slate-200">{pI}</span>.<span className="text-slate-500">{sI}</span>
                  </>
                ) : (
                  <span className="text-slate-500">{hI.slice(0, 12)}{"•".repeat(48)}</span>
                )}
              </p>
              <div className="mt-3 flex items-center gap-2">
                <button type="button" onClick={() => setRevealId((v) => !v)} className="inline-flex h-8 items-center gap-1.5 rounded border border-slate-600 px-3 font-medium text-slate-200 hover:bg-slate-700/60 text-xs">
                  {revealId ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  {revealId ? "Hide ID token" : "Show ID token"}
                </button>
                <button type="button" onClick={() => navigator.clipboard.writeText(idToken)} className="inline-flex h-8 items-center gap-1.5 rounded border border-slate-600 px-3 font-medium text-slate-200 hover:bg-slate-700/60 text-xs">
                  <Copy className="h-3.5 w-3.5" />
                  Copy ID token
                </button>
              </div>
            </div>
          </Panel>
        </div>
      )}

      {/* Revocation Panel */}
      <Panel className="border-red-500/30 p-4">
        <div className="flex items-center justify-between gap-6">
          <div>
            <h2 className="font-medium text-slate-100">Revoke this session</h2>
            <p className="mt-1 max-w-xl text-slate-400">
              Adds the token ID to the Redis blocklist until the token would have expired. Every later request with this token is rejected with 401, and you're signed out now.
            </p>
            {error && <p role="alert" className="mt-2 text-red-300">{error}</p>}
          </div>
          <ConfirmButton
            label="Revoke session"
            confirmLabel="Revoke now"
            tone="danger-solid"
            onConfirm={async () => {
              setError(null);
              try {
                await revoke();
              } catch (e) {
                setError(e instanceof Error ? e.message : "Couldn't revoke the session.");
              }
            }}
          />
        </div>
      </Panel>
    </div>
  );
}

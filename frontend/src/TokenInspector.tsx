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
  const { token, claims, header, revoke } = useSession();
  const now = useNow(1000);
  const [reveal, setReveal] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!token || !claims) return null;

  const totalMs = (claims.exp - claims.iat) * 1000;
  const remainingMs = claims.exp * 1000 - now;
  const fraction = Math.min(Math.max(remainingMs / totalMs, 0), 1);
  const railColor = fraction > 0.5 ? "bg-sky-400" : fraction > 0.2 ? "bg-amber-400" : "bg-red-500";
  const [h, p, s] = token.split(".");

  const rows: { claim: string; meaning: string; value: ReactNode }[] = [
    { claim: "sub", meaning: "User ID", value: claims.sub },
    { claim: "tid", meaning: "Tenant ID", value: claims.tid },
    { claim: "role", meaning: "Role", value: <RoleBadge role={claims.role} /> },
    { claim: "jti", meaning: "Token ID, used for revocation", value: <>{claims.jti}<CopyButton value={claims.jti} label="Copy token ID" /></> },
    { claim: "iss", meaning: "Issuer", value: claims.iss },
    { claim: "aud", meaning: "Audience", value: claims.aud },
    { claim: "iat", meaning: "Issued at", value: formatDateTime(claims.iat * 1000) },
    { claim: "exp", meaning: "Expires at", value: formatDateTime(claims.exp * 1000) },
  ];

  return (
    <div className="mx-auto w-full max-w-4xl">
      <PageHeader title="Token inspector">
        The access token behind this session, decoded in your browser. The server verifies the signature on every request.
      </PageHeader>

      <div className="space-y-4">
        <Panel className="p-4">
          <div className="flex items-baseline justify-between">
            <span className="text-slate-400">Time remaining</span>
            <span className={`font-mono text-2xl font-medium tabular-nums ${fraction > 0.2 ? "text-slate-100" : "text-red-300"}`} role="timer" aria-live="off">
              {mmss(remainingMs)}
            </span>
          </div>
          {/* The rail drains as the token ages, shifting from blue to amber to red. */}
          <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-slate-700" aria-hidden>
            <div className={`h-full ${railColor} motion-safe:transition-[width] motion-safe:duration-1000 motion-safe:ease-linear`} style={{ width: `${fraction * 100}%` }} />
          </div>
          <p className="mt-2 text-xs text-slate-400">Expires {formatDateTime(claims.exp * 1000)}. You're signed out automatically at that time.</p>
        </Panel>

        <Panel title="Decoded claims">
          <div className="border-b border-slate-700 px-4 py-2.5 font-mono text-xs text-slate-400">
            header {JSON.stringify(header)}
          </div>
          <dl className="divide-y divide-slate-700/70">
            {rows.map((r) => (
              <div key={r.claim} className="grid grid-cols-[56px_220px_minmax(0,1fr)] items-center gap-3 px-4 py-2">
                <dt className="font-mono text-slate-400">{r.claim}</dt>
                <dd className="text-slate-400">{r.meaning}</dd>
                <dd className="break-all font-mono text-slate-100">{r.value}</dd>
              </div>
            ))}
          </dl>
        </Panel>

        <Panel title="Encoded token">
          <div className="p-4">
            <p className="break-all font-mono text-xs leading-relaxed" aria-label={reveal ? "Encoded token" : "Encoded token (hidden)"}>
              {reveal ? (
                <>
                  <span className="text-sky-300">{h}</span>.<span className="text-slate-200">{p}</span>.<span className="text-slate-500">{s}</span>
                </>
              ) : (
                <span className="text-slate-500">{h.slice(0, 12)}{"•".repeat(48)}</span>
              )}
            </p>
            <div className="mt-3 flex items-center gap-2">
              <button type="button" onClick={() => setReveal((v) => !v)} className="inline-flex h-8 items-center gap-1.5 rounded border border-slate-600 px-3 font-medium text-slate-200 hover:bg-slate-700/60">
                {reveal ? <EyeOff className="h-4 w-4" aria-hidden /> : <Eye className="h-4 w-4" aria-hidden />}
                {reveal ? "Hide token" : "Show token"}
              </button>
              <button type="button" onClick={() => navigator.clipboard.writeText(token)} className="inline-flex h-8 items-center gap-1.5 rounded border border-slate-600 px-3 font-medium text-slate-200 hover:bg-slate-700/60">
                <Copy className="h-4 w-4" aria-hidden />
                Copy token
              </button>
            </div>
          </div>
        </Panel>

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
                try { await revoke(); } catch (e) { setError(e instanceof Error ? e.message : "Couldn't revoke the session."); }
              }}
            />
          </div>
        </Panel>
      </div>
    </div>
  );
}

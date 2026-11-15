import { useEffect, useState, type FormEvent } from "react";
import { NavLink, Navigate, Route, Routes, useSearchParams, useNavigate } from "react-router-dom";
import { Activity, Building2, KeyRound, LogOut, Shield, Users, type LucideIcon } from "lucide-react";
import { useSession } from "./session";
import { RoleBadge } from "./ui";
import TokenInspector from "./TokenInspector";
import RbacDirectory from "./RbacDirectory";
import AuditFeed from "./AuditFeed";

interface NavItem { to: string; label: string; icon: LucideIcon; roles: string[] }

// NOTE: hiding nav items is a courtesy, not security. Every endpoint behind
// these views enforces the same roles on the server (auth.require_roles).
const NAV: NavItem[] = [
  { to: "/token", label: "Token inspector", icon: KeyRound, roles: ["Admin", "Auditor", "Employee"] },
  { to: "/directory", label: "Directory", icon: Users, roles: ["Admin", "Auditor"] },
  { to: "/audit", label: "Audit feed", icon: Activity, roles: ["Admin", "Auditor"] },
];

const field =
  "h-9 w-full rounded border border-slate-700 bg-slate-950/50 px-3 text-slate-100 placeholder:text-slate-500";

function SignIn() {
  const { startLogin, notice } = useSession();
  const [tenant, setTenant] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await startLogin(tenant);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to initiate sign-in.");
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-full items-center justify-center p-6">
      <form onSubmit={submit} className="w-full max-w-sm rounded-md border border-slate-700 bg-slate-800/40 p-6">
        <div className="mb-5 flex items-center gap-2.5">
          <Shield className="h-5 w-5 text-sky-400" aria-hidden />
          <span className="text-base font-semibold text-slate-100">SentinelAuth</span>
        </div>
        {notice && (
          <p role="status" className="mb-4 rounded border border-amber-400/30 bg-amber-400/10 px-3 py-2 text-amber-200">
            {notice}
          </p>
        )}
        <div className="space-y-3">
          <label className="block">
            <span className="mb-1 block text-slate-400">Tenant ID</span>
            <input
              className={field}
              value={tenant}
              onChange={(e) => setTenant(e.target.value)}
              placeholder="acme-kk"
              autoComplete="organization"
              required
              autoFocus
            />
          </label>
        </div>
        {error && <p role="alert" className="mt-3 text-red-300 text-sm">{error}</p>}
        <button
          type="submit"
          disabled={busy}
          className="mt-5 h-9 w-full rounded bg-sky-500 font-medium text-slate-950 hover:bg-sky-400 disabled:opacity-60 transition-colors"
        >
          {busy ? "Redirecting..." : "Sign in with SentinelAuth"}
        </button>
      </form>
    </main>
  );
}

function Callback() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { handleCallback } = useSession();
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const errorParam = searchParams.get("error");
    const errorDesc = searchParams.get("error_description");
    if (errorParam) {
      setError(errorDesc || errorParam);
      return;
    }

    const code = searchParams.get("code");
    const state = searchParams.get("state");

    if (!code || !state) {
      setError("Missing code or state in callback.");
      return;
    }

    handleCallback(code, state)
      .then(() => {
        // Strip code from browser history and URL
        window.history.replaceState({}, document.title, window.location.pathname);
        navigate("/token", { replace: true });
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Authentication failed.");
      });
  }, [searchParams, handleCallback, navigate]);

  if (error) {
    return (
      <main className="flex min-h-full items-center justify-center p-6">
        <div className="w-full max-w-sm rounded-md border border-slate-700 bg-slate-800/40 p-6 text-center">
          <h2 className="text-base font-semibold text-red-400 mb-2">Sign-in failed</h2>
          <p className="text-sm text-slate-300 mb-4">{error}</p>
          <button
            onClick={() => navigate("/", { replace: true })}
            className="h-9 px-4 rounded bg-slate-700 text-slate-100 hover:bg-slate-600 text-sm font-medium"
          >
            Return to sign in
          </button>
        </div>
      </main>
    );
  }

  return (
    <main className="flex min-h-full items-center justify-center p-6">
      <div className="flex items-center gap-3 text-slate-400">
        <div className="h-4 w-4 animate-spin rounded-full border-2 border-sky-400 border-t-transparent" />
        <span>Completing authentication...</span>
      </div>
    </main>
  );
}

function Shell() {
  const { claims, signOut } = useSession();
  if (!claims) return null;
  const items = NAV.filter((n) => n.roles.includes(claims.role));

  return (
    <div className="flex h-full">
      <aside className="flex w-60 shrink-0 flex-col border-r border-slate-700 bg-slate-950/40">
        <div className="flex h-14 items-center gap-2.5 border-b border-slate-700 px-4">
          <Shield className="h-5 w-5 text-sky-400" aria-hidden />
          <span className="font-semibold text-slate-100">SentinelAuth</span>
        </div>
        <nav aria-label="Primary" className="flex-1 space-y-0.5 p-2">
          {items.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `flex h-9 items-center gap-2.5 rounded px-3 ${
                  isActive ? "bg-slate-800 text-sky-300" : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
                }`
              }
            >
              <Icon className="h-4 w-4" aria-hidden />
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-slate-700 p-2">
          <button onClick={signOut} className="flex h-9 w-full items-center gap-2.5 rounded px-3 text-slate-400 hover:bg-slate-800/60 hover:text-slate-200">
            <LogOut className="h-4 w-4" aria-hidden />
            Sign out
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Same h-14 as the sidebar brand row so the two bottom borders line up. */}
        <header className="flex h-14 shrink-0 items-center justify-between border-b border-slate-700 px-6">
          <div className="flex items-center gap-2.5" aria-label="Active tenant">
            <Building2 className="h-4 w-4 text-slate-400" aria-hidden />
            <span className="font-medium text-slate-100">{claims.tenant_name}</span>
            <span className="rounded border border-slate-700 px-1.5 py-0.5 font-mono text-xs text-slate-400">{claims.tenant_slug}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-slate-300">{claims.name}</span>
            <RoleBadge role={claims.role} />
          </div>
        </header>
        <main className="flex min-h-0 flex-1 flex-col overflow-auto p-6">
          <Routes>
            <Route path="/token" element={<TokenInspector />} />
            {claims.role !== "Employee" && <Route path="/directory" element={<RbacDirectory />} />}
            {claims.role !== "Employee" && <Route path="/audit" element={<AuditFeed />} />}
            <Route path="*" element={<Navigate to="/token" replace />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}

export default function App() {
  const { claims } = useSession();
  return (
    <Routes>
      <Route path="/callback" element={<Callback />} />
      <Route path="/*" element={claims ? <Shell /> : <SignIn />} />
    </Routes>
  );
}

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
        <div className="mb-8 flex items-center gap-3">
          <span className="auth-grid flex h-11 w-11 items-center justify-center rounded-lg border border-emerald-300/20 bg-emerald-300/5">
            <Shield className="h-5 w-5 text-emerald-300" aria-hidden />
          </span>
          <div><span className="block text-base font-semibold tracking-tight text-slate-100">SentinelAuth</span><span className="auth-eyebrow">Identity control plane</span></div>
        </div>
        <p className="auth-eyebrow mb-2">Workspace access</p>
        <h1 className="mb-2 text-2xl font-semibold tracking-tight text-slate-100">Sign in to your tenant</h1>
        <p className="mb-6 leading-6 text-slate-400">Use your organization ID to continue through the secure sign-in flow.</p>
        {notice && (
          <p role="status" className="mb-4 rounded border border-amber-400/30 bg-amber-400/10 px-3 py-2 text-amber-200">
            {notice}
          </p>
        )}
        <div className="space-y-3">
          <label className="block">
          <span className="mb-1.5 block font-medium text-slate-300">Organization ID</span>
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
          className="mt-5 h-10 w-full rounded-md border border-emerald-200/30 bg-emerald-300 font-semibold text-slate-950 hover:bg-emerald-200 disabled:opacity-60 transition-colors"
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
    <div className="auth-shell flex h-full">
      <aside className="auth-rail auth-sidebar flex w-60 shrink-0 flex-col border-r">
        <div className="flex h-[4.5rem] items-center gap-3 border-b px-4">
          <span className="auth-grid flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-emerald-300/20 bg-emerald-300/5"><Shield className="h-4 w-4 text-emerald-300" aria-hidden /></span>
          <div className="auth-sidebar-label"><span className="block font-semibold tracking-tight text-slate-100">SentinelAuth</span><span className="auth-eyebrow">Access fabric</span></div>
        </div>
        <div className="auth-sidebar-label px-4 pb-2 pt-6"><p className="auth-eyebrow">Workspace</p></div>
        <nav aria-label="Primary" className="flex-1 space-y-1 px-2 py-1">
          {items.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `flex h-10 items-center gap-3 rounded-md px-3 ${
                  isActive ? "auth-nav-active" : "text-slate-400 hover:bg-white/5 hover:text-slate-200"
                }`
              }
            >
              <Icon className="h-4 w-4" aria-hidden />
              <span className="auth-sidebar-label">{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="border-t p-2">
          <button onClick={signOut} className="flex h-10 w-full items-center gap-3 rounded-md px-3 text-slate-400 hover:bg-white/5 hover:text-slate-200">
            <LogOut className="h-4 w-4" aria-hidden />
            <span className="auth-sidebar-label">Sign out</span>
          </button>
        </div>
      </aside>

      <div className="auth-main flex min-w-0 flex-1 flex-col">
        {/* Same h-14 as the sidebar brand row so the two bottom borders line up. */}
        <header className="auth-topbar flex min-h-[4.5rem] shrink-0 items-center justify-between gap-3 border-b border-white/10 px-6">
          <div className="flex items-center gap-2.5" aria-label="Active tenant">
            <Building2 className="h-4 w-4 text-emerald-300" aria-hidden />
            <span className="truncate font-medium text-slate-100">{claims.tenant_name}</span>
            <span className="auth-mono rounded border border-white/10 bg-white/5 px-2 py-1 text-[10px] uppercase tracking-wide text-slate-400">{claims.tenant_slug}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-slate-300">{claims.name}</span>
            <RoleBadge role={claims.role} />
          </div>
        </header>
        <main className="auth-content flex min-h-0 flex-1 flex-col overflow-auto p-6">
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

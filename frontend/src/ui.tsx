import { useEffect, useState, type ReactNode } from "react";

export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(id);
  }, [intervalMs]);
  return now;
}

const ROLE_STYLE: Record<string, string> = {
  Admin: "border-sky-400/40 bg-sky-400/10 text-sky-300",
  Auditor: "border-violet-400/40 bg-violet-400/10 text-violet-300",
  Employee: "border-slate-600 bg-slate-700/40 text-slate-300",
};

export function RoleBadge({ role }: { role: string }) {
  return (
    <span className={`inline-flex h-5 items-center rounded border px-1.5 text-xs font-medium ${ROLE_STYLE[role] ?? ROLE_STYLE.Employee}`}>
      {role}
    </span>
  );
}

export function PageHeader({ title, children }: { title: string; children: ReactNode }) {
  return (
    <header className="mb-7 border-b border-white/10 pb-5">
      <p className="auth-eyebrow mb-2">Identity operations / console</p>
      <h1 className="text-2xl font-semibold tracking-tight text-slate-100">{title}</h1>
      <p className="mt-2 max-w-2xl leading-6 text-slate-400">{children}</p>
    </header>
  );
}

export function Panel({ title, children, className = "" }: { title?: string; children: ReactNode; className?: string }) {
  return (
    <section className={`auth-panel ${className}`}>
      {title && <h2 className="border-b border-white/10 px-4 py-3 font-medium text-slate-100">{title}</h2>}
      {children}
    </section>
  );
}

type Tone = "neutral" | "danger" | "danger-solid";

/** Two-step button for destructive actions. The first click arms it for five
 *  seconds; the second performs the action, so a stray click can't kill a session. */
export function ConfirmButton(props: {
  label: string;
  confirmLabel?: string;
  onConfirm: () => Promise<void> | void;
  tone?: Tone;
  disabled?: boolean;
  title?: string;
  icon?: ReactNode;
}) {
  const { label, confirmLabel = "Confirm", onConfirm, tone = "neutral", disabled, title, icon } = props;
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!armed) return;
    const id = setTimeout(() => setArmed(false), 5000);
    return () => clearTimeout(id);
  }, [armed]);

  const base = "inline-flex h-8 items-center gap-1.5 rounded px-3 font-medium disabled:cursor-not-allowed disabled:opacity-40";
  const idle: Record<Tone, string> = {
    neutral: "border border-slate-600 text-slate-200 hover:bg-slate-700/60",
    danger: "border border-red-500/50 text-red-300 hover:bg-red-500/10",
    "danger-solid": "bg-red-600 text-white hover:bg-red-500",
  };

  async function run() {
    setBusy(true);
    try { await onConfirm(); } finally { setBusy(false); setArmed(false); }
  }

  if (!armed) {
    return (
      <button type="button" className={`${base} ${idle[tone]}`} disabled={disabled} title={title} onClick={() => setArmed(true)}>
        {icon}{label}
      </button>
    );
  }
  return (
    <span className="inline-flex items-center gap-2">
      <button type="button" className={`${base} bg-red-600 text-white hover:bg-red-500`} disabled={busy} onClick={run}>
        {busy ? "Working" : confirmLabel}
      </button>
      <button type="button" className={`${base} border border-slate-600 text-slate-300 hover:bg-slate-700/60`} disabled={busy} onClick={() => setArmed(false)}>
        Cancel
      </button>
    </span>
  );
}

export const formatDateTime = (value: number | string | null) =>
  value === null ? "Never" : new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" }).format(new Date(value));

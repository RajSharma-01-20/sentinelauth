import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ArrowDownToLine, Pause, Play } from "lucide-react";
import { api, streamAuditEvents, type AuditEvent, type Severity, type StreamStatus } from "./api";
import { PageHeader } from "./ui";

const MAX_EVENTS = 500; // bound memory in a feed that can run all day

const EVENT_LABEL: Record<string, string> = {
  "auth.login_failed": "Failed login",
  "auth.login_succeeded": "Login",
  "token.revoked": "Token revoked",
  "user.suspended": "User suspended",
  "user.reinstated": "User reinstated",
};

const LEVEL: Record<Severity, { text: string; label: string; bar: string }> = {
  info: { text: "text-slate-400", label: "info", bar: "border-l-slate-600" },
  warning: { text: "text-amber-300", label: "warn", bar: "border-l-amber-400" },
  critical: { text: "text-red-300", label: "crit", bar: "border-l-red-500" },
};

const STATUS: Record<StreamStatus, { dot: string; text: string }> = {
  connecting: { dot: "bg-slate-400", text: "Connecting" },
  live: { dot: "bg-emerald-400", text: "Live" },
  reconnecting: { dot: "bg-amber-400", text: "Reconnecting" },
  ended: { dot: "bg-red-400", text: "Stream ended" },
  forbidden: { dot: "bg-red-400", text: "No access" },
};

type Filter = "all" | "warning" | "critical";
const FILTERS: { id: Filter; label: string }[] = [
  { id: "all", label: "All" },
  { id: "warning", label: "Warnings and above" },
  { id: "critical", label: "Critical" },
];
const RANK: Record<Severity, number> = { info: 0, warning: 1, critical: 2 };

const clock = (iso: string) =>
  new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(new Date(iso));

const summarise = (d: Record<string, unknown>) => Object.entries(d).map(([k, v]) => `${k}=${String(v)}`).join(" ");

export default function AuditFeed() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [status, setStatus] = useState<StreamStatus>("connecting");
  const [filter, setFilter] = useState<Filter>("all");
  const [frozen, setFrozen] = useState<AuditEvent[] | null>(null); // snapshot while paused
  const [atBottom, setAtBottom] = useState(true);
  const scroller = useRef<HTMLDivElement>(null);

  const push = useCallback((incoming: AuditEvent[]) => {
    setEvents((prev) => {
      const seen = new Set(prev.map((e) => e.id));
      const fresh = incoming.filter((e) => !seen.has(e.id));
      return fresh.length ? [...prev, ...fresh].slice(-MAX_EVENTS) : prev;
    });
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    // Backfill first, then go live; push() de-duplicates anything that overlaps.
    api<AuditEvent[]>("/api/audit?limit=100").then((h) => push([...h].reverse())).catch(() => undefined);
    streamAuditEvents({ signal: ac.signal, onStatus: setStatus, onEvent: (e) => push([e]) });
    return () => ac.abort();
  }, [push]);

  const shown = useMemo(() => {
    const source = frozen ?? events;
    return filter === "all" ? source : source.filter((e) => RANK[e.severity] >= RANK[filter]);
  }, [frozen, events, filter]);
  const pending = frozen ? events.length - frozen.length : 0;

  // Terminal behaviour: follow new lines unless the reader scrolled up.
  useLayoutEffect(() => {
    const el = scroller.current;
    if (el && atBottom) el.scrollTop = el.scrollHeight;
  }, [shown, atBottom]);

  const onScroll = () => {
    const el = scroller.current;
    if (el) setAtBottom(el.scrollHeight - el.scrollTop - el.clientHeight < 24);
  };

  const st = STATUS[status];
  const btn = "inline-flex h-8 items-center gap-1.5 rounded border border-slate-600 px-3 font-medium text-slate-200 hover:bg-slate-700/60";

  return (
    <div className="mx-auto flex min-h-0 w-full max-w-6xl flex-1 flex-col">
      <PageHeader title="Audit feed">
        Security events for this tenant as they happen: sign-ins, revoked tokens and suspensions.
      </PageHeader>

      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-2 text-slate-300" role="status">
            <span className={`h-2 w-2 rounded-full ${st.dot} ${status === "live" ? "motion-safe:animate-pulse" : ""}`} aria-hidden />
            {st.text}
          </span>
          <div className="inline-flex overflow-hidden rounded border border-slate-600" role="group" aria-label="Filter by severity">
            {FILTERS.map((f) => (
              <button
                key={f.id}
                type="button"
                aria-pressed={filter === f.id}
                onClick={() => setFilter(f.id)}
                className={`h-8 px-3 ${filter === f.id ? "bg-slate-700 text-slate-100" : "text-slate-400 hover:bg-slate-800"}`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>
        <div className="flex items-center gap-2">
          {!atBottom && (
            <button type="button" className={btn} onClick={() => { setAtBottom(true); }}>
              <ArrowDownToLine className="h-4 w-4" aria-hidden />Jump to latest
            </button>
          )}
          {frozen ? (
            <button type="button" className={btn} onClick={() => setFrozen(null)}>
              <Play className="h-4 w-4" aria-hidden />Resume{pending > 0 ? ` (${pending} new)` : ""}
            </button>
          ) : (
            <button type="button" className={btn} onClick={() => setFrozen(events)}>
              <Pause className="h-4 w-4" aria-hidden />Pause
            </button>
          )}
        </div>
      </div>

      <div className="min-h-[320px] flex-1 overflow-hidden rounded-md border border-slate-700 bg-slate-950">
        <div ref={scroller} onScroll={onScroll} className="h-full overflow-auto" role="log" aria-live="off" aria-label="Security events">
          <div className="min-w-[780px] font-mono text-xs">
            <div className="sticky top-0 grid grid-cols-[84px_48px_150px_minmax(0,1fr)_120px] gap-3 border-b border-slate-700 bg-slate-900 px-4 py-2 font-sans text-sm text-slate-400">
              <span>Time</span><span>Level</span><span>Event</span><span>Actor and detail</span><span>IP address</span>
            </div>
            {shown.length === 0 && (
              <p className="px-4 py-10 text-center font-sans text-sm text-slate-400">
                {status === "forbidden"
                  ? "Your role can't view the audit feed."
                  : "No events yet. Failed logins, revoked tokens and suspensions in this tenant appear here as they happen."}
              </p>
            )}
            {shown.map((e) => {
              const lv = LEVEL[e.severity];
              return (
                <div key={e.id} className={`grid grid-cols-[84px_48px_150px_minmax(0,1fr)_120px] gap-3 border-l-2 px-4 py-1.5 hover:bg-slate-900 ${lv.bar}`}>
                  <time dateTime={e.created_at} className="text-slate-500">{clock(e.created_at)}</time>
                  <span className={lv.text}>{lv.label}</span>
                  <span className="truncate text-slate-100" title={e.event_type}>{EVENT_LABEL[e.event_type] ?? e.event_type}</span>
                  <span className="truncate text-slate-400">
                    <span className="text-slate-200">{e.actor_email ?? "unknown"}</span>{" "}
                    {summarise(e.detail)}
                  </span>
                  <span className="truncate text-slate-500">{e.ip_address ?? "-"}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}

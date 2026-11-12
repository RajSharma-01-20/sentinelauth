// Thin API layer. The access token lives in a module variable (memory only).
// It is never written to localStorage/sessionStorage/cookies, so XSS cannot
// read it from storage and CSRF has nothing to ride on. Trade-off: a page
// reload signs you out. Production deployments typically add a rotating
// HttpOnly refresh cookie; that is out of scope here.

export type Severity = "info" | "warning" | "critical";

export interface AuditEvent {
  id: string;
  event_type: string;
  severity: Severity;
  actor_email: string | null;
  ip_address: string | null;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface DirectoryUser {
  id: string;
  email: string;
  display_name: string;
  role: "Admin" | "Auditor" | "Employee";
  tenant: string;
  is_suspended: boolean;
  last_login_at: string | null;
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

let accessToken: string | null = null;
let onUnauthorized: (() => void) | null = null;

export const setAccessToken = (t: string | null) => { accessToken = t; };
export const setUnauthorizedHandler = (fn: (() => void) | null) => { onUnauthorized = fn; };

export async function api<T = void>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body) headers.set("Content-Type", "application/json");
  if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);

  const res = await fetch(path, { ...init, headers });
  // A 401 on an authenticated call means revoked/expired: drop the session.
  // (Skipped during sign-in, where no token exists yet.)
  if (res.status === 401 && accessToken) onUnauthorized?.();
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    throw new ApiError(res.status, typeof body?.detail === "string" ? body.detail : `Request failed (${res.status})`);
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}

export type StreamStatus = "connecting" | "live" | "reconnecting" | "ended" | "forbidden";

function parseFrame(frame: string): { event: string; data: string } | null {
  let event = "message";
  const data: string[] = [];
  for (const line of frame.split("\n")) {
    if (line.startsWith(":")) continue; // keep-alive comment
    if (line.startsWith("event:")) event = line.slice(6).trim();
    else if (line.startsWith("data:")) data.push(line.slice(5).trimStart());
  }
  return data.length ? { event, data: data.join("\n") } : null;
}

/** Reads /api/audit/stream with fetch() instead of EventSource, because
 *  EventSource cannot send an Authorization header and a token in the URL
 *  would end up in server and proxy logs. Reconnects with backoff. */
export async function streamAuditEvents(opts: {
  signal: AbortSignal;
  onEvent: (e: AuditEvent) => void;
  onStatus: (s: StreamStatus) => void;
}): Promise<void> {
  const { signal, onEvent, onStatus } = opts;
  let delay = 1000;
  while (!signal.aborted) {
    onStatus("connecting");
    try {
      const res = await fetch("/api/audit/stream", {
        headers: { Authorization: `Bearer ${accessToken}`, Accept: "text/event-stream" },
        signal,
      });
      if (res.status === 401) { onUnauthorized?.(); onStatus("ended"); return; }
      if (res.status === 403) { onStatus("forbidden"); return; }
      if (!res.ok || !res.body) throw new Error(`stream failed (${res.status})`);

      onStatus("live");
      delay = 1000;
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += value.replace(/\r\n/g, "\n");
        let end: number;
        while ((end = buffer.indexOf("\n\n")) !== -1) {
          const frame = parseFrame(buffer.slice(0, end));
          buffer = buffer.slice(end + 2);
          if (!frame) continue;
          if (frame.event === "terminated") { onUnauthorized?.(); onStatus("ended"); return; }
          if (frame.event === "audit") onEvent(JSON.parse(frame.data) as AuditEvent);
        }
      }
    } catch {
      if (signal.aborted) return;
    }
    onStatus("reconnecting");
    await new Promise((r) => setTimeout(r, delay));
    delay = Math.min(delay * 2, 15000);
  }
}

import { useEffect, useMemo, useState } from "react";
import { Search, UserCheck, UserX } from "lucide-react";
import { api, ApiError, type DirectoryUser } from "./api";
import { useSession } from "./session";
import { ConfirmButton, PageHeader, Panel, RoleBadge, formatDateTime } from "./ui";

export default function RbacDirectory() {
  const { claims } = useSession();
  const [users, setUsers] = useState<DirectoryUser[] | null>(null);
  const [query, setQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const isAdmin = claims?.role === "Admin";

  useEffect(() => {
    api<DirectoryUser[]>("/api/users")
      .then(setUsers)
      .catch((e) => setError(e instanceof ApiError ? e.message : "Couldn't load users."));
  }, []);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (users ?? []).filter((u) => !q || u.display_name.toLowerCase().includes(q) || u.email.toLowerCase().includes(q) || u.role.toLowerCase().includes(q));
  }, [users, query]);

  async function setSuspended(u: DirectoryUser, suspend: boolean) {
    setError(null);
    try {
      const updated = await api<DirectoryUser>(`/api/users/${u.id}/${suspend ? "suspend" : "reinstate"}`, { method: "POST" });
      setUsers((list) => (list ?? []).map((x) => (x.id === updated.id ? updated : x)));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Couldn't update the user.");
    }
  }

  return (
    <div className="mx-auto w-full max-w-5xl">
      <PageHeader title="Directory">
        People in {claims?.tenant_name} and the role each one holds. Suspending a user also revokes every session they have open.
      </PageHeader>

      <div className="mb-3 flex items-center justify-between gap-4">
        <label className="relative block w-72">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" aria-hidden />
          <span className="sr-only">Search users</span>
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by name, email or role"
            className="h-9 w-full rounded border border-slate-700 bg-slate-950/50 pl-9 pr-3 text-slate-100 placeholder:text-slate-500"
          />
        </label>
        <span className="text-slate-400" aria-live="polite">{users ? `${visible.length} of ${users.length} users` : ""}</span>
      </div>

      {error && <p role="alert" className="mb-3 rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-red-200">{error}</p>}

      <Panel className="overflow-x-auto">
        <table className="w-full min-w-[820px] text-left">
          <thead>
            <tr className="border-b border-slate-700 text-slate-400">
              <th scope="col" className="px-4 py-2.5 font-medium">User</th>
              <th scope="col" className="px-4 py-2.5 font-medium">Role</th>
              <th scope="col" className="px-4 py-2.5 font-medium">Tenant</th>
              <th scope="col" className="px-4 py-2.5 font-medium">Status</th>
              <th scope="col" className="px-4 py-2.5 font-medium">Last sign-in</th>
              <th scope="col" className="px-4 py-2.5 text-right font-medium">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-700/70">
            {users === null && !error && (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-400">Loading users</td></tr>
            )}
            {users !== null && visible.length === 0 && (
              <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-400">No users match "{query}". Try a different name, email or role.</td></tr>
            )}
            {visible.map((u) => {
              const self = u.id === claims?.sub;
              return (
                <tr key={u.id} className="hover:bg-slate-800/60">
                  <td className="px-4 py-2.5">
                    <div className="font-medium text-slate-100">{u.display_name}</div>
                    <div className="text-slate-400">{u.email}</div>
                  </td>
                  <td className="px-4 py-2.5"><RoleBadge role={u.role} /></td>
                  <td className="px-4 py-2.5 font-mono text-xs text-slate-300">{u.tenant}</td>
                  <td className="px-4 py-2.5">
                    {u.is_suspended ? (
                      <span className="inline-flex items-center gap-1.5 text-red-300"><span className="h-1.5 w-1.5 rounded-full bg-red-400" aria-hidden />Suspended</span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-slate-300"><span className="h-1.5 w-1.5 rounded-full bg-emerald-400" aria-hidden />Active</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-slate-400">{formatDateTime(u.last_login_at)}</td>
                  <td className="px-4 py-2.5 text-right">
                    {isAdmin && (u.is_suspended ? (
                      <ConfirmButton label="Reinstate" confirmLabel="Reinstate user" icon={<UserCheck className="h-4 w-4" aria-hidden />} onConfirm={() => setSuspended(u, false)} />
                    ) : (
                      <ConfirmButton
                        label="Suspend"
                        confirmLabel="Suspend user"
                        tone="danger"
                        icon={<UserX className="h-4 w-4" aria-hidden />}
                        disabled={self}
                        title={self ? "You can't suspend your own account" : undefined}
                        onConfirm={() => setSuspended(u, true)}
                      />
                    ))}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </Panel>
      {!isAdmin && <p className="mt-3 text-slate-400">Auditors have read-only access. Ask an Admin to suspend or reinstate users.</p>}
    </div>
  );
}

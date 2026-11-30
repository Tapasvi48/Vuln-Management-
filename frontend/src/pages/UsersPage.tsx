import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createUser, getLdapSettings, listUsers, saveLdapSettings, testLdap, updateUser, type AuthUser, type LdapSettings } from "../api/client";
import { useAuth } from "../auth/AuthGate";

/** Users and access: staff roles, OEM / MSP partner accounts, and Active Directory sign-in. */

const ROLES: [string, string, string][] = [
  ["admin", "Admin", "Everything, including users and settings"],
  ["analyst", "Analyst", "Work vulnerabilities and tickets; no user management"],
  ["viewer", "Viewer", "Read only"],
  ["oem", "OEM", "Portal: tickets assigned to their organization"],
  ["msp", "MSP", "Portal: tickets assigned to their organization"],
];
const err = (e: unknown) => (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ?? "Something went wrong.";

function UserDialog({ user, onClose }: { user: AuthUser | null; onClose: () => void }) {
  const queryClient = useQueryClient();
  const [f, setF] = useState({ name: user?.name ?? "", email: user?.email ?? "", role: user?.role ?? "analyst",
    organization: user?.organization ?? "", password: "" });
  const external = f.role === "oem" || f.role === "msp";
  const save = useMutation({
    mutationFn: () => user
      ? updateUser(user.id, { name: f.name, role: f.role, organization: f.organization, ...(f.password ? { password: f.password } : {}) })
      : createUser({ ...f, organization: f.organization || undefined, password: f.password || undefined }),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ["users"] }); onClose(); },
  });
  return createPortal(
    <div className="modal-back" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <form className="modal" role="dialog" aria-modal="true" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        <h2 className="modal-h">{user ? "Edit user" : "Add user"}</h2>
        <div className="grid2">
          <div className="field"><label htmlFor="u-n">Name</label><input id="u-n" className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required /></div>
          <div className="field"><label htmlFor="u-e">Email</label><input id="u-e" className="input" type="email" value={f.email} disabled={!!user} onChange={(e) => setF({ ...f, email: e.target.value })} required /></div>
        </div>
        <div className="field">
          <span className="sub" style={{ fontSize: 12.5, color: "var(--fg-2)" }}>Role</span>
          <div className="role-pick">
            {ROLES.map(([k, l, d]) => (
              <label key={k} className={f.role === k ? "on" : ""}>
                <input type="radio" name="role" value={k} checked={f.role === k} onChange={() => setF({ ...f, role: k as AuthUser["role"] })} />
                <b>{l}</b><span>{d}</span>
              </label>
            ))}
          </div>
        </div>
        {external && (
          <div className="field"><label htmlFor="u-o">Organization</label>
            <input id="u-o" className="input" value={f.organization} onChange={(e) => setF({ ...f, organization: e.target.value })} placeholder="e.g. Ericsson" required />
            <span className="sub" style={{ fontSize: 12 }}>Tickets assigned to exactly this name appear in their portal.</span></div>
        )}
        <div className="field"><label htmlFor="u-p">{user ? "Reset password (optional)" : "Temporary password"}</label>
          <input id="u-p" className="input" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />
          <span className="sub" style={{ fontSize: 12 }}>They choose their own at first sign-in. Leave empty for Active Directory users.</span></div>
        {save.isError && <div className="auth-err">{err(save.error)}</div>}
        <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
          <button type="button" className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={save.isPending}>{user ? "Save" : "Add user"}</button>
        </div>
      </form>
    </div>,
    document.body
  );
}

function AdPanel() {
  const q = useQuery({ queryKey: ["ldap"], queryFn: getLdapSettings });
  const [f, setF] = useState<LdapSettings | null>(null);
  const [test, setTest] = useState({ username: "", password: "" });
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => { if (q.data) setF(q.data); }, [q.data]);
  const save = useMutation({ mutationFn: () => saveLdapSettings(f!), onSuccess: () => setMsg("Saved.") });
  const run = useMutation({ mutationFn: () => testLdap(test), onSuccess: (r) => setMsg(r.detail) });
  if (!f) return null;
  return (
    <section className="db-card stack" style={{ gap: 12 }}>
      <div className="row">
        <h2 className="pb-h grow">Active Directory sign-in</h2>
        <button role="switch" aria-checked={f.enabled} aria-label="Allow Active Directory sign-in" className="toggle"
          onClick={() => setF({ ...f, enabled: !f.enabled })} style={{ border: 0, cursor: "pointer" }}><i /></button>
      </div>
      <div className="grid2">
        <div className="field"><label htmlFor="ad-s">Server</label><input id="ad-s" className="input input-sm" placeholder="ldaps://dc01.corp.local:636" value={f.server_url} onChange={(e) => setF({ ...f, server_url: e.target.value })} /></div>
        <div className="field"><label htmlFor="ad-b">Bind as</label><input id="ad-b" className="input input-sm" placeholder="{username}@corp.local" value={f.bind_template} onChange={(e) => setF({ ...f, bind_template: e.target.value })} /></div>
        <div className="field"><label htmlFor="ad-d">Account domain</label><input id="ad-d" className="input input-sm" placeholder="corp.local" value={f.allowed_domain} onChange={(e) => setF({ ...f, allowed_domain: e.target.value })} /></div>
        <div className="field"><label htmlFor="ad-r">New AD users get</label>
          <select id="ad-r" className="input input-sm" value={f.default_role} onChange={(e) => setF({ ...f, default_role: e.target.value })}>
            <option value="viewer">Viewer</option><option value="analyst">Analyst</option>
          </select></div>
      </div>
      <label className="row" style={{ gap: 8, fontSize: 13 }}>
        <input type="checkbox" checked={f.verify_tls} onChange={(e) => setF({ ...f, verify_tls: e.target.checked })} /> Check the server certificate (ldaps)
      </label>
      <div className="row wrap" style={{ gap: 8 }}>
        <input className="input input-sm" placeholder="Test user name" value={test.username} onChange={(e) => setTest({ ...test, username: e.target.value })} style={{ width: 180 }} aria-label="Test user name" />
        <input className="input input-sm" type="password" placeholder="Password" value={test.password} onChange={(e) => setTest({ ...test, password: e.target.value })} style={{ width: 180 }} aria-label="Test password" />
        <button className="btn btn-sm" onClick={() => run.mutate()} disabled={run.isPending || !test.username}>Test sign-in</button>
        <button className="btn btn-primary btn-sm right" onClick={() => save.mutate()} disabled={save.isPending}>Save</button>
      </div>
      {msg && <span className="sub">{msg}</span>}
    </section>
  );
}

export function UsersPage() {
  const { user: me } = useAuth();
  const queryClient = useQueryClient();
  const q = useQuery({ queryKey: ["users"], queryFn: listUsers, enabled: me?.role === "admin" });
  const [editing, setEditing] = useState<AuthUser | null | "new">(null);
  const toggle = useMutation({
    mutationFn: (u: AuthUser) => updateUser(u.id, { is_active: !u.is_active }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["users"] }),
  });
  if (me && me.role !== "admin") return <div className="db-card sub">Only admins manage users.</div>;
  if (!me) return <div className="db-card sub">Sign-in is not set up yet. Reload to create the admin account.</div>;
  const users = q.data ?? [];
  const partners = users.filter((u) => u.external).length;
  return (
    <div className="stack" style={{ gap: 14 }}>
      <section className="pb-progress">
        <div className="pb-stat"><span className="num">{users.filter((u) => !u.external).length}</span><span>staff</span></div>
        <div className="pb-stat"><span className="num">{partners}</span><span>OEM / MSP partners</span></div>
        <div className="pb-stat"><span className="num">{users.filter((u) => !u.is_active).length}</span><span>disabled</span></div>
      </section>
      <section className="tablewrap">
        <div className="tbar">
          <h2 className="pb-h grow">Users</h2>
          <button className="btn btn-primary btn-sm" onClick={() => setEditing("new")}>Add user</button>
        </div>
        <div className="tscroll" style={{ maxHeight: "none" }}>
          <table>
            <thead><tr><th style={{ textAlign: "left" }}>Name</th><th style={{ textAlign: "left" }}>Role</th><th style={{ textAlign: "left" }}>Organization</th><th>Sign-in</th><th>Last sign-in</th><th>Status</th><th /></tr></thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td style={{ padding: "10px 14px" }}><b style={{ fontWeight: 550 }}>{u.name}</b><div className="sub">{u.email}</div></td>
                  <td><span className={`tone ${u.role === "admin" ? "info" : u.external ? "pink" : "off"}`}>{u.role_label}</span></td>
                  <td>{u.organization ?? <span className="dash">—</span>}</td>
                  <td style={{ textAlign: "center" }} className="sub">{u.auth_source === "ldap" ? "Active Directory" : "Password"}</td>
                  <td style={{ textAlign: "center" }} className="sub">{u.last_login_at ? new Date(u.last_login_at).toLocaleDateString() : "Never"}</td>
                  <td style={{ textAlign: "center" }}>{u.is_active ? <span className="tone low">Active</span> : <span className="tone off">Disabled</span>}</td>
                  <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                    <button className="btn btn-ghost btn-sm" onClick={() => setEditing(u)}>Edit</button>{" "}
                    {u.id !== me?.id && <button className="btn btn-ghost btn-sm" onClick={() => toggle.mutate(u)}>{u.is_active ? "Disable" : "Enable"}</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <AdPanel />
      {editing && <UserDialog user={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </div>
  );
}

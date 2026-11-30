import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { changePassword, getAuthStatus, login, setToken, setupAdmin, type AuthUser } from "../api/client";
import { PortalApp } from "../pages/PortalPage";

/**
 * Decides what the browser shows: first-run setup, sign-in, a forced password change, the
 * OEM / MSP portal, or the full app. With no users yet (a fresh install) the API is open and
 * the setup screen creates the first admin.
 */

const AuthContext = createContext<{ user: AuthUser | null; signOut: () => void }>({ user: null, signOut: () => {} });
export const useAuth = () => useContext(AuthContext);

function errorText(e: unknown, fallback: string): string {
  return (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ?? fallback;
}

function Shell({ title, sub, children }: { title: string; sub: string; children: ReactNode }) {
  return (
    <div className="auth-wrap">
      <div className="auth-card">
        <div className="auth-brand">
          <svg width="30" height="30" viewBox="0 0 26 26" fill="none" aria-hidden="true">
            <circle cx="13" cy="13" r="11.25" stroke="var(--accent)" strokeWidth="1.5" />
            <path d="M5.5 15.5c3.6 0 5.2-2.4 7.5-2.4s3.9 2.4 7.5 2.4" stroke="var(--accent)" strokeWidth="1.5" strokeLinecap="round" />
          </svg>
          <span>Vulnerability management</span>
        </div>
        <h1>{title}</h1>
        <p className="sub">{sub}</p>
        {children}
      </div>
    </div>
  );
}

function SetupScreen({ onDone }: { onDone: () => void }) {
  const [f, setF] = useState({ name: "", email: "", password: "" });
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  return (
    <Shell title="Create the admin account" sub="First run - this account manages users, OEM and MSP access, and settings.">
      <form className="stack" style={{ gap: 12 }} onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setErr(null);
        try { const r = await setupAdmin(f); setToken(r.token); onDone(); } catch (x) { setErr(errorText(x, "Could not create the account.")); } finally { setBusy(false); }
      }}>
        <div className="field"><label htmlFor="s-n">Name</label><input id="s-n" className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required /></div>
        <div className="field"><label htmlFor="s-e">Work email</label><input id="s-e" className="input" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} required /></div>
        <div className="field"><label htmlFor="s-p">Password</label><input id="s-p" className="input" type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} required />
          <span className="sub" style={{ fontSize: 12 }}>10+ characters, upper and lower case and a number.</span></div>
        {err && <div className="auth-err">{err}</div>}
        <button className="btn btn-primary" type="submit" disabled={busy}>{busy ? "Creating…" : "Create admin and sign in"}</button>
      </form>
    </Shell>
  );
}

function LoginScreen({ ldap, onDone }: { ldap: boolean; onDone: () => void }) {
  const [method, setMethod] = useState<"local" | "ldap">("local");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  return (
    <Shell title="Sign in" sub="Security team, OEM and MSP partners sign in here.">
      {ldap && (
        <div className="seg" style={{ alignSelf: "flex-start" }}>
          <button type="button" aria-pressed={method === "local"} onClick={() => setMethod("local")}>Email</button>
          <button type="button" aria-pressed={method === "ldap"} onClick={() => setMethod("ldap")}>Active Directory</button>
        </div>
      )}
      <form className="stack" style={{ gap: 12 }} onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setErr(null);
        try { const r = await login({ email, password, method }); setToken(r.token); onDone(); } catch (x) { setErr(errorText(x, "Could not sign in.")); } finally { setBusy(false); }
      }}>
        <div className="field"><label htmlFor="l-e">{method === "ldap" ? "AD user name" : "Email"}</label>
          <input id="l-e" className="input" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus /></div>
        <div className="field"><label htmlFor="l-p">Password</label>
          <input id="l-p" className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></div>
        {err && <div className="auth-err">{err}</div>}
        <button className="btn btn-primary" type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
      </form>
    </Shell>
  );
}

function ChangePasswordScreen({ onDone }: { onDone: () => void }) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState<string | null>(null);
  return (
    <Shell title="Set your password" sub="Your account was created with a temporary password. Choose your own to continue.">
      <form className="stack" style={{ gap: 12 }} onSubmit={async (e) => {
        e.preventDefault(); setErr(null);
        try { await changePassword({ new_password: pw }); onDone(); } catch (x) { setErr(errorText(x, "Could not change the password.")); }
      }}>
        <div className="field"><label htmlFor="c-p">New password</label><input id="c-p" className="input" type="password" value={pw} onChange={(e) => setPw(e.target.value)} required autoFocus />
          <span className="sub" style={{ fontSize: 12 }}>10+ characters, upper and lower case and a number.</span></div>
        {err && <div className="auth-err">{err}</div>}
        <button className="btn btn-primary" type="submit">Save and continue</button>
      </form>
    </Shell>
  );
}

export function AuthGate({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const status = useQuery({ queryKey: ["auth-status"], queryFn: getAuthStatus, retry: 1 });
  const refresh = () => { queryClient.clear(); status.refetch(); };
  useEffect(() => {
    const onOut = () => status.refetch();
    window.addEventListener("vm-signed-out", onOut);
    return () => window.removeEventListener("vm-signed-out", onOut);
  }, [status]);
  const signOut = () => { setToken(null); refresh(); };

  if (status.isLoading) return <div className="auth-wrap"><span className="sub">Loading…</span></div>;
  if (status.isError) return <div className="auth-wrap"><span className="sub">Cannot reach the server. Is the backend running?</span></div>;
  const s = status.data!;
  if (s.setup_required) return <SetupScreen onDone={refresh} />;
  if (s.auth_enabled && !s.user) return <LoginScreen ldap={s.ldap_enabled} onDone={refresh} />;
  if (s.user?.must_change_password) return <ChangePasswordScreen onDone={refresh} />;
  return (
    <AuthContext.Provider value={{ user: s.user, signOut }}>
      {s.user?.external ? <PortalApp /> : children}
    </AuthContext.Provider>
  );
}

import { useMutation, useQuery } from "@tanstack/react-query";
import { Activity, FileSearch, ShieldCheck, Siren } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { Logo } from "../components/Layout";
import { Button, Field, Input, Notice, Switch } from "../components/ui";
import { api, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import type { Me } from "../lib/types";

interface AuthConfig { registration_enabled: boolean; demo_login_enabled: boolean; password_reset_exposes_token: boolean; email_configured: boolean }
const useAuthConfig = () => useQuery({ queryKey: ["auth-config"], queryFn: () => api<AuthConfig>("/auth/config"), staleTime: Infinity });

const POINTS = [
  { icon: Activity, title: "Monitor", text: "Search, triage and inspect security events in one place." },
  { icon: FileSearch, title: "Analyse", text: "Upload logs to parse them and surface suspicious patterns." },
  { icon: Siren, title: "Investigate", text: "Track incidents from first alert to closure, with a full timeline." },
  { icon: ShieldCheck, title: "Report", text: "Export evidence-based findings as PDF or CSV." },
];

function AuthShell({ title, subtitle, children, footer }: { title: string; subtitle?: string; children: ReactNode; footer?: ReactNode }) {
  return (
    <div className="grid min-h-screen lg:grid-cols-[1fr_minmax(420px,520px)]">
      <aside className="relative hidden flex-col justify-between overflow-hidden border-r border-line bg-sidebar p-10 lg:flex">
        <svg className="pointer-events-none absolute inset-0 size-full opacity-40" aria-hidden>
          <defs><pattern id="grid" width="44" height="44" patternUnits="userSpaceOnUse"><path d="M44 0H0V44" fill="none" stroke="#1a2738" strokeWidth="1" /></pattern></defs>
          <rect width="100%" height="100%" fill="url(#grid)" />
        </svg>
        <div className="relative"><Logo /></div>
        <div className="relative max-w-lg">
          <h2 className="text-2xl leading-snug font-semibold tracking-tight">A working environment for the security analyst's whole investigation.</h2>
          <dl className="mt-8 grid gap-5 sm:grid-cols-2">
            {POINTS.map((point) => (
              <div key={point.title}>
                <dt className="flex items-center gap-2 text-sm font-medium"><point.icon size={15} className="text-cyan" />{point.title}</dt>
                <dd className="mt-1 text-xs leading-relaxed text-ink-2">{point.text}</dd>
              </div>
            ))}
          </dl>
        </div>
        <p className="relative text-xs text-ink-3">AI output is always labelled, and demonstration data is never presented as real.</p>
      </aside>
      <main className="flex items-center justify-center p-5">
        <div className="w-full max-w-sm">
          <div className="mb-6 lg:hidden"><Logo /></div>
          <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
          {subtitle && <p className="mt-1 text-sm text-ink-2">{subtitle}</p>}
          <div className="mt-5">{children}</div>
          {footer && <div className="mt-5 text-center text-xs text-ink-2">{footer}</div>}
        </div>
      </main>
    </div>
  );
}

const TextLink = ({ to, children }: { to: string; children: ReactNode }) => <Link to={to} className="font-medium text-cyan hover:underline">{children}</Link>;

export function LoginPage() {
  const { setMe } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const config = useAuthConfig();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const destination = (location.state as { from?: string } | null)?.from ?? "/";
  const finish = (me: Me) => { setMe(me); navigate(destination, { replace: true }); };
  const login = useMutation({ mutationFn: () => api<Me>("/auth/login", { method: "POST", body: { email, password } }), onSuccess: finish });
  const demo = useMutation({ mutationFn: () => api<Me>("/auth/demo-login", { method: "POST" }), onSuccess: finish });
  const submit = (event: FormEvent) => { event.preventDefault(); login.mutate(); };
  const error = login.error ?? demo.error;
  return (
    <AuthShell title="Sign in" subtitle="Access your security workspace." footer={config.data?.registration_enabled !== false && <>New to SentinelCore? <TextLink to="/register">Create a workspace</TextLink></>}>
      <form onSubmit={submit} className="space-y-3" noValidate>
        {error && <Notice tone="crit">{errorMessage(error)}</Notice>}
        <Field label="Email">{(id) => <Input id={id} type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />}</Field>
        <Field label="Password">{(id) => <Input id={id} type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>
        <div className="text-right"><TextLink to="/forgot-password"><span className="text-xs">Forgot password?</span></TextLink></div>
        <Button type="submit" variant="primary" className="w-full" loading={login.isPending} disabled={!email || !password}>Sign in</Button>
      </form>
      {config.data?.demo_login_enabled && (
        <div className="mt-4 border-t border-line pt-4">
          <Button className="w-full" loading={demo.isPending} onClick={() => demo.mutate()}>Explore the demo workspace</Button>
          <p className="mt-2 text-center text-xs text-ink-3">Uses synthetic data. No configuration or API keys needed.</p>
        </div>
      )}
    </AuthShell>
  );
}

export function RegisterPage() {
  const { setMe } = useAuth();
  const navigate = useNavigate();
  const [form, setForm] = useState({ full_name: "", email: "", workspace_name: "", password: "", load_demo_data: true });
  const set = (key: keyof typeof form) => (event: { target: { value: string } }) => setForm({ ...form, [key]: event.target.value });
  const register = useMutation({ mutationFn: () => api<Me>("/auth/register", { method: "POST", body: form }), onSuccess: (me) => { setMe(me); navigate("/", { replace: true }); } });
  return (
    <AuthShell title="Create your workspace" subtitle="You become its owner and can invite your team later." footer={<>Already have an account? <TextLink to="/login">Sign in</TextLink></>}>
      <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); register.mutate(); }}>
        {register.error && <Notice tone="crit">{errorMessage(register.error)}</Notice>}
        <Field label="Full name">{(id) => <Input id={id} required autoComplete="name" value={form.full_name} onChange={set("full_name")} />}</Field>
        <Field label="Work email">{(id) => <Input id={id} type="email" required autoComplete="email" value={form.email} onChange={set("email")} />}</Field>
        <Field label="Workspace or company name">{(id) => <Input id={id} required minLength={2} autoComplete="organization" value={form.workspace_name} onChange={set("workspace_name")} />}</Field>
        <Field label="Password" hint="At least 12 characters, with letters and a number or symbol.">{(id) => <Input id={id} type="password" required minLength={12} autoComplete="new-password" value={form.password} onChange={set("password")} />}</Field>
        <div className="flex items-start justify-between gap-3 rounded-md border border-line bg-card p-2.5">
          <div>
            <p className="text-xs font-medium">Load demonstration data</p>
            <p className="mt-0.5 text-xs text-ink-3">Clearly labelled synthetic records. You can remove them at any time in Settings.</p>
          </div>
          <Switch label="Load demonstration data" checked={form.load_demo_data} onChange={(value) => setForm({ ...form, load_demo_data: value })} />
        </div>
        <Button type="submit" variant="primary" className="w-full" loading={register.isPending}>Create workspace</Button>
      </form>
    </AuthShell>
  );
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const config = useAuthConfig();
  const forgot = useMutation({ mutationFn: () => api<{ message: string; dev_reset_token?: string }>("/auth/forgot-password", { method: "POST", body: { email } }) });
  return (
    <AuthShell title="Reset your password" subtitle="Enter your email and we will issue a one-time reset code." footer={<TextLink to="/login">Back to sign in</TextLink>}>
      {forgot.data ? (
        <div className="space-y-3">
          <Notice tone="ok">{forgot.data.message}</Notice>
          {forgot.data.dev_reset_token && (
            <Notice tone="warn" title="Development mode" action={<Link to={`/reset-password?token=${encodeURIComponent(forgot.data.dev_reset_token)}`} className="text-xs font-medium whitespace-nowrap text-cyan hover:underline">Continue</Link>}>
              Email is not configured, so the reset code is available here. This is disabled in production.
            </Notice>
          )}
          {!forgot.data.dev_reset_token && !config.data?.email_configured && <Notice tone="warn">This deployment has no email service configured, so ask an administrator for help if no message arrives.</Notice>}
          {!forgot.data.dev_reset_token && <Link to="/reset-password" className="block text-center text-xs font-medium text-cyan hover:underline">I have a reset code</Link>}
        </div>
      ) : (
        <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); forgot.mutate(); }}>
          {forgot.error && <Notice tone="crit">{errorMessage(forgot.error)}</Notice>}
          <Field label="Email">{(id) => <Input id={id} type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} />}</Field>
          <Button type="submit" variant="primary" className="w-full" loading={forgot.isPending}>Send reset code</Button>
        </form>
      )}
    </AuthShell>
  );
}

export function ResetPasswordPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [token, setToken] = useState(params.get("token") ?? "");
  const [password, setPassword] = useState("");
  const reset = useMutation({ mutationFn: () => api("/auth/reset-password", { method: "POST", body: { token, password } }) });
  return (
    <AuthShell title="Choose a new password" subtitle="All your active sessions will be signed out." footer={<TextLink to="/login">Back to sign in</TextLink>}>
      {reset.isSuccess ? (
        <div className="space-y-3"><Notice tone="ok">Your password has been changed.</Notice><Button variant="primary" className="w-full" onClick={() => navigate("/login")}>Continue to sign in</Button></div>
      ) : (
        <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); reset.mutate(); }}>
          {reset.error && <Notice tone="crit">{errorMessage(reset.error)}</Notice>}
          <Field label="Reset code">{(id) => <Input id={id} required autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} className="font-mono" />}</Field>
          <Field label="New password" hint="At least 12 characters, with letters and a number or symbol.">{(id) => <Input id={id} type="password" required minLength={12} autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>
          <Button type="submit" variant="primary" className="w-full" loading={reset.isPending}>Change password</Button>
        </form>
      )}
    </AuthShell>
  );
}

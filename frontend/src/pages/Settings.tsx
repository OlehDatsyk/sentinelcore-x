import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Check, Copy, History, Lock, Pencil, Plus, Server, Trash2, User as UserIcon, Users } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Button, Card, Chip, ConfirmDialog, DemoTag, EmptyState, ErrorState, Field, IconButton, Input, Modal, Mono, Notice, Pagination, SearchInput, Select, SeverityBadge, Switch, TableSkeleton, Tabs, useToast } from "../components/ui";
import { api, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatDateTime, formatFull, humanize, initials, timeAgo } from "../lib/format";
import type { Asset, AuditRow, Page, SessionRow, User, Workspace } from "../lib/types";

type Tab = "profile" | "security" | "workspace" | "team" | "assets" | "audit";

function Profile() {
  const { me, refresh } = useAuth();
  const toast = useToast();
  const [name, setName] = useState(me!.user.full_name);
  const [title, setTitle] = useState(me!.user.job_title ?? "");
  const save = useMutation({
    mutationFn: () => api("/auth/me", { method: "PATCH", body: { full_name: name, job_title: title || null } }),
    onSuccess: () => { toast.show("Profile updated."); void refresh(); },
  });
  return (
    <Card title="Your profile" className="max-w-2xl">
      <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); save.mutate(); }}>
        {save.error && <Notice tone="crit">{errorMessage(save.error)}</Notice>}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Full name">{(id) => <Input id={id} required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
          <Field label="Job title">{(id) => <Input id={id} maxLength={120} value={title} onChange={(e) => setTitle(e.target.value)} />}</Field>
          <Field label="Email" hint="Contact an administrator to change your email.">{(id) => <Input id={id} disabled value={me!.user.email} />}</Field>
          <Field label="Role">{(id) => <Input id={id} disabled value={humanize(me!.user.role)} />}</Field>
        </div>
        <Button type="submit" variant="primary" loading={save.isPending}>Save profile</Button>
      </form>
    </Card>
  );
}

function SecurityTab() {
  const toast = useToast();
  const client = useQueryClient();
  const [form, setForm] = useState({ current_password: "", new_password: "" });
  const change = useMutation({
    mutationFn: () => api("/auth/change-password", { method: "POST", body: form }),
    onSuccess: () => { setForm({ current_password: "", new_password: "" }); toast.show("Password changed. Your other sessions were signed out."); void client.invalidateQueries({ queryKey: ["sessions"] }); },
  });
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: () => api<SessionRow[]>("/auth/sessions") });
  const revoke = useMutation({
    mutationFn: (id: string) => api(`/auth/sessions/${id}`, { method: "DELETE" }),
    onSuccess: () => { toast.show("Session signed out."); void client.invalidateQueries({ queryKey: ["sessions"] }); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  return (
    <div className="grid items-start gap-3 xl:grid-cols-2">
      <Card title="Change password">
        <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); change.mutate(); }}>
          {change.error && <Notice tone="crit">{errorMessage(change.error)}</Notice>}
          <Field label="Current password">{(id) => <Input id={id} type="password" required autoComplete="current-password" value={form.current_password} onChange={(e) => setForm({ ...form, current_password: e.target.value })} />}</Field>
          <Field label="New password" hint="At least 12 characters, with letters and a number or symbol.">{(id) => <Input id={id} type="password" required minLength={12} autoComplete="new-password" value={form.new_password} onChange={(e) => setForm({ ...form, new_password: e.target.value })} />}</Field>
          <Button type="submit" variant="primary" loading={change.isPending}>Change password</Button>
        </form>
      </Card>
      <Card title="Active sessions" bodyClass="">
        {sessions.isLoading ? <TableSkeleton rows={2} /> : sessions.isError ? <ErrorState compact error={sessions.error} /> : (
          <ul>
            {sessions.data?.map((session) => (
              <li key={session.id} className="flex items-center gap-3 border-b border-line-soft px-4 py-2.5 last:border-0">
                <div className="min-w-0 flex-1">
                  <p className="flex items-center gap-2 text-xs font-medium"><Mono>{session.ip_address ?? "Unknown address"}</Mono>{session.current && <Chip tone="ok">This device</Chip>}</p>
                  <p className="truncate text-2xs text-ink-3" title={session.user_agent ?? ""}>{session.user_agent ?? "Unknown browser"}</p>
                  <p className="text-2xs text-ink-3">Active {timeAgo(session.last_seen_at)}</p>
                </div>
                {!session.current && <Button size="sm" onClick={() => revoke.mutate(session.id)}>Sign out</Button>}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

const TIMEZONES = ["UTC", "Europe/London", "Europe/Paris", "Europe/Kyiv", "America/New_York", "America/Chicago", "America/Los_Angeles", "Asia/Dubai", "Asia/Singapore", "Asia/Tokyo", "Australia/Sydney"];

function WorkspaceTab() {
  const { me, isAdmin, refresh } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const workspace = me!.workspace;
  const [form, setForm] = useState({ name: workspace.name, timezone: workspace.timezone, retention_days: workspace.retention_days, ai_provider: workspace.ai_provider });
  const [confirmClear, setConfirmClear] = useState(false);
  const save = useMutation({
    mutationFn: () => api("/workspace", { method: "PATCH", body: form }),
    onSuccess: () => { toast.show("Workspace updated."); void refresh(); void client.invalidateQueries({ queryKey: ["ai-status"] }); void client.invalidateQueries({ queryKey: ["health"] }); },
  });
  const after = (message: string) => { toast.show(message); setConfirmClear(false); void client.invalidateQueries(); void refresh(); };
  const load = useMutation({ mutationFn: () => api<Workspace>("/workspace/demo-data", { method: "POST" }), onSuccess: () => after("Demonstration data loaded."), onError: (error) => toast.show(errorMessage(error), "crit") });
  const clear = useMutation({ mutationFn: () => api<Workspace>("/workspace/demo-data", { method: "DELETE" }), onSuccess: () => after("Demonstration data removed."), onError: (error) => toast.show(errorMessage(error), "crit") });
  return (
    <div className="grid items-start gap-3 xl:grid-cols-2">
      <Card title="Workspace settings">
        <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); save.mutate(); }}>
          {save.error && <Notice tone="crit">{errorMessage(save.error)}</Notice>}
          <Field label="Workspace or company name" hint="Appears on reports.">{(id) => <Input id={id} required disabled={!isAdmin} minLength={2} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Display time zone">{(id) => <Select id={id} disabled={!isAdmin} value={form.timezone} onChange={(e) => setForm({ ...form, timezone: e.target.value })}>{[...new Set([form.timezone, ...TIMEZONES])].map((zone) => <option key={zone} value={zone}>{zone}</option>)}</Select>}</Field>
            <Field label="Event retention (days)" hint="Older real events are deleted automatically.">{(id) => <Input id={id} type="number" disabled={!isAdmin} min={7} max={3650} value={form.retention_days} onChange={(e) => setForm({ ...form, retention_days: Number(e.target.value) })} />}</Field>
          </div>
          <Field label="AI provider" hint="Automatic uses the first provider with a key. Off forces demonstration mode.">{(id) => <Select id={id} disabled={!isAdmin} value={form.ai_provider} onChange={(e) => setForm({ ...form, ai_provider: e.target.value })}><option value="auto">Automatic</option><option value="anthropic">Anthropic Claude</option><option value="openai">OpenAI</option><option value="gemini">Google Gemini</option><option value="none">Off (demonstration mode)</option></Select>}</Field>
          {isAdmin ? <Button type="submit" variant="primary" loading={save.isPending}>Save workspace</Button> : <p className="text-xs text-ink-3">An administrator can change these settings.</p>}
        </form>
      </Card>
      <Card title="Demonstration data" subtitle="Synthetic events, incidents, indicators, assets and a sample log analysis.">
        <p className="text-xs leading-relaxed text-ink-2">Every synthetic record is marked and uses reserved documentation IP ranges. Removing demo data leaves your real records untouched.</p>
        <div className="mt-3 flex items-center gap-3">
          {workspace.demo_loaded ? <><DemoTag label="Loaded" />{isAdmin && <Button variant="danger" icon={Trash2} onClick={() => setConfirmClear(true)}>Remove demonstration data</Button>}</> : <><Chip>Not loaded</Chip>{isAdmin && <Button icon={Plus} loading={load.isPending} onClick={() => load.mutate()}>Load demonstration data</Button>}</>}
        </div>
      </Card>
      {confirmClear && <ConfirmDialog title="Remove demonstration data?" confirmLabel="Remove" loading={clear.isPending} onCancel={() => setConfirmClear(false)} onConfirm={() => clear.mutate()}>All synthetic records will be deleted. Real events, incidents and uploads are not affected.</ConfirmDialog>}
    </div>
  );
}

function Team() {
  const { me, isAdmin } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState({ email: "", full_name: "", job_title: "", role: "analyst" });
  const [created, setCreated] = useState<{ email: string; password: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const members = useQuery({ queryKey: ["members"], queryFn: () => api<User[]>("/workspace/members") });
  const create = useMutation({
    mutationFn: () => api<{ user: User; temporary_password: string }>("/workspace/members", { method: "POST", body: { ...form, job_title: form.job_title || null } }),
    onSuccess: (result) => { setCreated({ email: result.user.email, password: result.temporary_password }); setAdding(false); setForm({ email: "", full_name: "", job_title: "", role: "analyst" }); void client.invalidateQueries({ queryKey: ["members"] }); },
  });
  const update = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) => api(`/workspace/members/${id}`, { method: "PATCH", body }),
    onSuccess: () => { toast.show("Member updated."); void client.invalidateQueries({ queryKey: ["members"] }); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  return (
    <Card title="Team members" subtitle="Viewers have read-only access. Analysts can triage and investigate. Admins can also manage settings and integrations." bodyClass="" actions={isAdmin && <Button variant="primary" icon={Plus} onClick={() => setAdding(true)}>Add member</Button>}>
      {members.isLoading ? <TableSkeleton rows={3} /> : members.isError ? <ErrorState error={members.error} retry={() => void members.refetch()} /> : (
        <ul>
          {members.data?.map((member) => {
            const editable = isAdmin && member.role !== "owner" && member.id !== me?.user.id;
            return (
              <li key={member.id} className="flex flex-wrap items-center gap-3 border-b border-line-soft px-4 py-2.5 last:border-0">
                <span className="flex size-8 items-center justify-center rounded-full bg-raised text-xs font-semibold text-cyan">{initials(member.full_name)}</span>
                <div className="min-w-0 flex-1 basis-44">
                  <p className="truncate text-sm font-medium">{member.full_name}{member.id === me?.user.id && <span className="ml-1.5 text-xs font-normal text-ink-3">(you)</span>}</p>
                  <p className="truncate text-xs text-ink-3">{member.email}{member.job_title && ` · ${member.job_title}`}</p>
                </div>
                <span className="text-xs text-ink-3">{member.last_login_at ? `Active ${timeAgo(member.last_login_at)}` : "Never signed in"}</span>
                {editable ? (
                  <>
                    <Select aria-label={`Role for ${member.full_name}`} className="w-28" value={member.role} onChange={(e) => update.mutate({ id: member.id, body: { role: e.target.value } })}><option value="admin">Admin</option><option value="analyst">Analyst</option><option value="viewer">Viewer</option></Select>
                    <Switch label={`${member.full_name} account active`} checked={member.is_active} onChange={(value) => update.mutate({ id: member.id, body: { is_active: value } })} />
                  </>
                ) : <Chip>{humanize(member.role)}</Chip>}
              </li>
            );
          })}
        </ul>
      )}
      {adding && (
        <Modal title="Add team member" onClose={() => setAdding(false)} footer={<><Button onClick={() => setAdding(false)}>Cancel</Button><Button type="submit" form="member-form" variant="primary" loading={create.isPending}>Add member</Button></>}>
          <form id="member-form" className="space-y-3" onSubmit={(event) => { event.preventDefault(); create.mutate(); }}>
            {create.error && <Notice tone="crit">{errorMessage(create.error)}</Notice>}
            <Field label="Full name">{(id) => <Input id={id} required value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} />}</Field>
            <Field label="Email">{(id) => <Input id={id} type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />}</Field>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Job title">{(id) => <Input id={id} value={form.job_title} onChange={(e) => setForm({ ...form, job_title: e.target.value })} />}</Field>
              <Field label="Role">{(id) => <Select id={id} value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}><option value="analyst">Analyst</option><option value="viewer">Viewer</option><option value="admin">Admin</option></Select>}</Field>
            </div>
          </form>
        </Modal>
      )}
      {created && (
        <Modal title="Member added" onClose={() => setCreated(null)} footer={<Button variant="primary" onClick={() => setCreated(null)}>Done</Button>}>
          <Notice tone="warn">Share this temporary password securely. It is shown only once, and the member should change it after first signing in.</Notice>
          <p className="mt-3 text-xs text-ink-2">{created.email}</p>
          <div className="mt-1 flex items-center gap-2">
            <code className="min-w-0 flex-1 rounded-md border border-line bg-[#0c1525] px-2.5 py-1.5 font-mono text-xs break-all">{created.password}</code>
            <Button size="sm" icon={copied ? Check : Copy} onClick={() => { void navigator.clipboard.writeText(created.password).then(() => setCopied(true)); }}>{copied ? "Copied" : "Copy"}</Button>
          </div>
        </Modal>
      )}
    </Card>
  );
}

function AssetForm({ asset, onClose }: { asset?: Asset; onClose: () => void }) {
  const toast = useToast();
  const client = useQueryClient();
  const [form, setForm] = useState({ name: asset?.name ?? "", asset_type: asset?.asset_type ?? "server", ip_address: asset?.ip_address ?? "", criticality: asset?.criticality ?? "medium", owner: asset?.owner ?? "" });
  const save = useMutation({
    mutationFn: () => { const body = { ...form, ip_address: form.ip_address || null, owner: form.owner || null }; return asset ? api(`/workspace/assets/${asset.id}`, { method: "PUT", body }) : api("/workspace/assets", { method: "POST", body }); },
    onSuccess: () => { toast.show(asset ? "Asset updated." : "Asset added."); void client.invalidateQueries({ queryKey: ["assets"] }); void client.invalidateQueries({ queryKey: ["dashboard"] }); onClose(); },
  });
  return (
    <Modal title={asset ? "Edit asset" : "Add asset"} onClose={onClose} footer={<><Button onClick={onClose}>Cancel</Button><Button type="submit" form="asset-form" variant="primary" loading={save.isPending}>Save asset</Button></>}>
      <form id="asset-form" className="space-y-3" onSubmit={(event) => { event.preventDefault(); save.mutate(); }}>
        {save.error && <Notice tone="crit">{errorMessage(save.error)}</Notice>}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Name">{(id) => <Input id={id} required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}</Field>
          <Field label="IP address" hint="Used to match events to this asset.">{(id) => <Input id={id} className="font-mono" value={form.ip_address} onChange={(e) => setForm({ ...form, ip_address: e.target.value })} />}</Field>
          <Field label="Type">{(id) => <Select id={id} value={form.asset_type} onChange={(e) => setForm({ ...form, asset_type: e.target.value })}>{["server", "workstation", "network", "cloud", "application", "database"].map((t) => <option key={t} value={t}>{humanize(t)}</option>)}</Select>}</Field>
          <Field label="Criticality">{(id) => <Select id={id} value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value })}>{["critical", "high", "medium", "low"].map((c) => <option key={c} value={c}>{humanize(c)}</option>)}</Select>}</Field>
        </div>
        <Field label="Owner">{(id) => <Input id={id} value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} />}</Field>
      </form>
    </Modal>
  );
}

function Assets() {
  const { canWrite } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [editing, setEditing] = useState<Asset | "new" | null>(null);
  const [removing, setRemoving] = useState<Asset | null>(null);
  const query = useQuery({ queryKey: ["assets", search, page], queryFn: () => api<Page<Asset>>("/workspace/assets", { params: { q: search, page, page_size: 15 } }), placeholderData: (previous) => previous });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/workspace/assets/${id}`, { method: "DELETE" }),
    onSuccess: () => { toast.show("Asset deleted."); setRemoving(null); void client.invalidateQueries({ queryKey: ["assets"] }); void client.invalidateQueries({ queryKey: ["dashboard"] }); },
    onError: (error) => toast.show(errorMessage(error), "crit"),
  });
  return (
    <Card title="Asset inventory" subtitle="Protected Assets on the dashboard counts these systems. Criticality feeds event risk scoring." bodyClass="" actions={<><SearchInput className="w-48" value={search} onChange={(value) => { setSearch(value); setPage(1); }} placeholder="Search name or IP" />{canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing("new")}>Add asset</Button>}</>}>
      {query.isLoading ? <TableSkeleton /> : query.isError ? <ErrorState error={query.error} retry={() => void query.refetch()} /> : !query.data?.items.length ? <EmptyState icon={Server} title={search ? "No assets match" : "No assets yet"}>Add the systems you protect so events can be weighed by what they affect.</EmptyState> : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[600px] text-left text-xs">
              <thead><tr className="border-b border-line text-2xs tracking-wide text-ink-3 uppercase">{["Name", "Type", "IP address", "Criticality", "Owner", ""].map((label) => <th key={label} scope="col" className="px-3 py-2 font-medium first:pl-4">{label}</th>)}</tr></thead>
              <tbody>
                {query.data.items.map((asset) => (
                  <tr key={asset.id} className="border-b border-line-soft last:border-0 hover:bg-raised/40">
                    <td className="py-1.5 pr-3 pl-4 font-medium"><span className="inline-flex items-center gap-1.5">{asset.name}{asset.is_demo && <DemoTag />}</span></td>
                    <td className="px-3 py-1.5 text-ink-2">{humanize(asset.asset_type)}</td>
                    <td className="px-3 py-1.5"><Mono>{asset.ip_address ?? "n/a"}</Mono></td>
                    <td className="px-3 py-1.5"><SeverityBadge severity={asset.criticality} /></td>
                    <td className="px-3 py-1.5 text-ink-2">{asset.owner ?? <span className="text-ink-3">n/a</span>}</td>
                    <td className="px-3 py-1 pr-4 text-right whitespace-nowrap">{canWrite && <><IconButton label={`Edit ${asset.name}`} icon={Pencil} className="size-7" onClick={() => setEditing(asset)} /><IconButton label={`Delete ${asset.name}`} icon={Trash2} className="size-7" onClick={() => setRemoving(asset)} /></>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination page={page} pageSize={15} total={query.data.total} onChange={setPage} />
        </>
      )}
      {editing && <AssetForm asset={editing === "new" ? undefined : editing} onClose={() => setEditing(null)} />}
      {removing && <ConfirmDialog title={`Delete ${removing.name}?`} loading={remove.isPending} onCancel={() => setRemoving(null)} onConfirm={() => remove.mutate(removing.id)}>This asset will be removed from the inventory. Existing events are not changed.</ConfirmDialog>}
    </Card>
  );
}

function Audit() {
  const { isAdmin } = useAuth();
  const [action, setAction] = useState("");
  const [page, setPage] = useState(1);
  const query = useQuery({ queryKey: ["audit", action, page], queryFn: () => api<Page<AuditRow>>("/workspace/audit", { params: { action, page, page_size: 25 } }), enabled: isAdmin, placeholderData: (previous) => previous });
  if (!isAdmin) return <Card><Notice>Only administrators can view the audit log.</Notice></Card>;
  return (
    <Card title="Audit log" subtitle="Security-relevant actions in this workspace. Secrets are never recorded." bodyClass="" actions={<SearchInput className="w-52" value={action} onChange={(value) => { setAction(value); setPage(1); }} placeholder="Filter by action" />}>
      {query.isLoading ? <TableSkeleton /> : query.isError ? <ErrorState error={query.error} retry={() => void query.refetch()} /> : !query.data?.items.length ? <EmptyState icon={History} title="No audit entries found" /> : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead><tr className="border-b border-line text-2xs tracking-wide text-ink-3 uppercase">{["Time", "Actor", "Action", "Target", "IP address"].map((label) => <th key={label} scope="col" className="px-3 py-2 font-medium first:pl-4">{label}</th>)}</tr></thead>
              <tbody>
                {query.data.items.map((row) => (
                  <tr key={row.id} className="border-b border-line-soft last:border-0">
                    <td className="tabular py-1.5 pr-3 pl-4 whitespace-nowrap text-ink-2" title={formatFull(row.created_at)}>{formatDateTime(row.created_at)}</td>
                    <td className="max-w-48 truncate px-3 py-1.5">{row.actor_email ?? "System"}</td>
                    <td className="px-3 py-1.5"><Mono>{row.action}</Mono></td>
                    <td className="px-3 py-1.5 text-ink-2">{row.target_type ?? ""} {row.target_id && <Mono className="text-ink-3">{row.target_id.slice(0, 8)}</Mono>}</td>
                    <td className="px-3 py-1.5"><Mono className="text-ink-2">{row.ip_address ?? ""}</Mono></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination page={page} pageSize={25} total={query.data.total} onChange={setPage} />
        </>
      )}
    </Card>
  );
}

export default function Settings() {
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "profile";
  return (
    <>
      <Tabs value={tab} onChange={(value) => setParams({ tab: value })} tabs={[
        { value: "profile", label: "Profile", icon: UserIcon }, { value: "security", label: "Security", icon: Lock }, { value: "workspace", label: "Workspace", icon: Building2 },
        { value: "team", label: "Team", icon: Users }, { value: "assets", label: "Assets", icon: Server }, { value: "audit", label: "Audit log", icon: History },
      ]} />
      {tab === "profile" && <Profile />}
      {tab === "security" && <SecurityTab />}
      {tab === "workspace" && <WorkspaceTab />}
      {tab === "team" && <Team />}
      {tab === "assets" && <Assets />}
      {tab === "audit" && <Audit />}
    </>
  );
}

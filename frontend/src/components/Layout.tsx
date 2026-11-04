import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity, Bell, Bot, ChevronsLeft, ChevronsRight, FileText, FileSearch, Globe2, LayoutDashboard, LogOut, Menu, PlugZap, Search, Settings as SettingsIcon, Siren, User as UserIcon, X, type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { cn, displayTimezone, formatFull, initials, timeAgo } from "../lib/format";
import type { NotificationItem, SearchResults, SystemHealth } from "../lib/types";
import { DemoTag, IconButton, SeverityBadge, Skeleton, StatusBadge } from "./ui";

const NAV: { to: string; label: string; icon: LucideIcon; title?: string }[] = [
  { to: "/", label: "Overview", icon: LayoutDashboard, title: "Security Overview" },
  { to: "/monitoring", label: "Security Monitoring", icon: Activity },
  { to: "/intel", label: "Threat Intelligence", icon: Globe2 },
  { to: "/logs", label: "Log Analysis", icon: FileSearch },
  { to: "/incidents", label: "Incident Management", icon: Siren },
  { to: "/analyst", label: "AI Security Analyst", icon: Bot },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/integrations", label: "Integrations", icon: PlugZap },
  { to: "/settings", label: "Settings", icon: SettingsIcon },
];

export function Logo({ compact }: { compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2.5">
      <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden>
        <path d="M16 2.500 27.500 7v9.200c0 6.700-4.700 11.300-11.500 13.300C9.200 27.500 4.500 22.900 4.500 16.200V7z" fill="#0f1c30" stroke="#22d3ee" strokeWidth="1.800" strokeLinejoin="round" />
        <path d="M10 16h3.200l1.800-4.500 2.600 8.500 1.600-4h2.800" fill="none" stroke="#3b82f6" strokeWidth="1.900" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      {!compact && <span className="text-[15px] font-semibold tracking-tight whitespace-nowrap text-ink">SentinelCore <span className="text-cyan">AI</span></span>}
    </span>
  );
}

function Sidebar({ collapsed, setCollapsed, mobileOpen, closeMobile }: { collapsed: boolean; setCollapsed: (value: boolean) => void; mobileOpen: boolean; closeMobile: () => void }) {
  const { me, signOut } = useAuth();
  const showCompact = collapsed && !mobileOpen;
  return (
    <>
      {mobileOpen && <div className="fixed inset-0 z-30 bg-black/60 lg:hidden" onClick={closeMobile} aria-hidden />}
      <aside className={cn("fixed inset-y-0 left-0 z-30 flex flex-col border-r border-line bg-sidebar transition-all duration-150", showCompact ? "lg:w-14" : "lg:w-60", "w-64", mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0")}>
        <div className={cn("flex h-13 shrink-0 items-center border-b border-line", showCompact ? "justify-center" : "justify-between px-4")}>
          <Link to="/" aria-label="SentinelCore AI home" onClick={closeMobile}><Logo compact={showCompact} /></Link>
          {mobileOpen && <IconButton label="Close menu" icon={X} onClick={closeMobile} className="lg:hidden" />}
        </div>
        <nav aria-label="Main" className="flex-1 space-y-0.5 overflow-y-auto p-2">
          {NAV.map((item) => (
            <NavLink key={item.to} to={item.to} end={item.to === "/"} onClick={closeMobile} title={showCompact ? item.label : undefined}
              className={({ isActive }) => cn("group relative flex h-8 items-center gap-2.5 rounded-md text-sm font-medium transition-colors", showCompact ? "justify-center" : "px-2.5",
                isActive ? "bg-primary/12 text-ink" : "text-ink-2 hover:bg-raised hover:text-ink")}>
              {({ isActive }) => (<>
                {isActive && <span className="absolute top-1.5 bottom-1.5 left-0 w-0.5 rounded-full bg-cyan" aria-hidden />}
                <item.icon size={16} className={isActive ? "text-cyan" : ""} />
                {!showCompact && <span className="truncate">{item.label}</span>}
              </>)}
            </NavLink>
          ))}
        </nav>
        <button type="button" onClick={() => setCollapsed(!collapsed)} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          className={cn("mx-2 mb-2 hidden h-7 items-center gap-2 rounded-md text-xs text-ink-3 hover:bg-raised hover:text-ink lg:flex", showCompact ? "justify-center" : "px-2.5")}>
          {collapsed ? <ChevronsRight size={14} /> : <><ChevronsLeft size={14} /> Collapse</>}
        </button>
        {me && (
          <div className={cn("flex items-center gap-2.5 border-t border-line p-3", showCompact && "flex-col")}>
            <Link to="/settings" onClick={closeMobile} aria-label="Account settings" className="flex size-8 shrink-0 items-center justify-center rounded-md bg-raised text-xs font-semibold text-cyan ring-1 ring-line hover:ring-cyan/50">{initials(me.user.full_name)}</Link>
            {!showCompact && (
              <div className="min-w-0 flex-1">
                <p className="truncate text-xs font-medium text-ink">{me.user.full_name}</p>
                <p className="truncate text-2xs text-ink-3" title={me.workspace.name}>{me.workspace.name} · <span className="capitalize">{me.user.role}</span></p>
              </div>
            )}
            <IconButton label="Log out" icon={LogOut} onClick={() => void signOut()} className="size-7" />
          </div>
        )}
      </aside>
    </>
  );
}

function CommandPalette({ onClose }: { onClose: () => void }) {
  const [term, setTerm] = useState("");
  const [debounced, setDebounced] = useState("");
  const navigate = useNavigate();
  useEffect(() => { const timer = setTimeout(() => setDebounced(term.trim()), 200); return () => clearTimeout(timer); }, [term]);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") onClose(); };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);
  const results = useQuery({ queryKey: ["search", debounced], queryFn: () => api<SearchResults>("/search", { params: { q: debounced } }), enabled: debounced.length >= 2 });
  const go = (to: string) => { navigate(to); onClose(); };
  const pages = NAV.filter((item) => item.label.toLowerCase().includes(term.toLowerCase()));
  const data = results.data;
  const hasResults = !!data && (data.events.length + data.incidents.length + data.indicators.length + data.uploads.length > 0);
  const row = "flex w-full items-center gap-2.5 px-3 py-1.5 text-left text-sm hover:bg-raised focus:bg-raised focus:outline-none";
  return createPortal(
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-[#04070e]/75 p-4 pt-[12vh] animate-fade" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div role="dialog" aria-modal="true" aria-label="Search" className="w-full max-w-xl overflow-hidden rounded-lg border border-line bg-card shadow-2xl animate-pop">
        <div className="flex items-center gap-2.5 border-b border-line px-3">
          <Search size={15} className="text-ink-3" />
          <input autoFocus value={term} onChange={(event) => setTerm(event.target.value)} placeholder="Search events, incidents, indicators, log files or pages" aria-label="Global search" className="h-11 flex-1 bg-transparent text-sm outline-none placeholder:text-ink-3" />
          <kbd className="rounded border border-line px-1 font-mono text-[10px] text-ink-3">Esc</kbd>
        </div>
        <div className="max-h-[52vh] overflow-y-auto py-1">
          {term.length < 2 || pages.length ? (
            <Group label="Pages">{pages.map((item) => <button key={item.to} className={row} onClick={() => go(item.to)}><item.icon size={14} className="text-ink-3" />{item.label}</button>)}</Group>
          ) : null}
          {debounced.length >= 2 && results.isLoading && <div className="space-y-2 p-3"><Skeleton /><Skeleton className="w-2/3" /></div>}
          {results.isError && <p className="p-3 text-xs text-[#fca5a5]">Search failed. Please try again.</p>}
          {data && !hasResults && !pages.length && <p className="p-4 text-center text-xs text-ink-2">No results for "{debounced}".</p>}
          {!!data?.events.length && <Group label="Events">{data.events.map((e) => <button key={e.id} className={row} onClick={() => go(`/monitoring?event=${e.id}`)}><SeverityBadge severity={e.severity} /><span className="font-mono text-xs text-ink-2">{e.ref}</span><span className="truncate text-ink">{e.description}</span>{e.is_demo && <DemoTag />}</button>)}</Group>}
          {!!data?.incidents.length && <Group label="Incidents">{data.incidents.map((i) => <button key={i.id} className={row} onClick={() => go(`/incidents/${i.id}`)}><SeverityBadge severity={i.severity} /><span className="font-mono text-xs text-ink-2">{i.ref}</span><span className="truncate">{i.title}</span>{i.is_demo && <DemoTag />}</button>)}</Group>}
          {!!data?.indicators.length && <Group label="Indicators">{data.indicators.map((i) => <button key={i.id} className={row} onClick={() => go(`/intel?value=${encodeURIComponent(i.value)}`)}><SeverityBadge severity={i.risk_level} /><span className="truncate font-mono text-xs">{i.value}</span>{i.is_demo && <DemoTag />}</button>)}</Group>}
          {!!data?.uploads.length && <Group label="Log files">{data.uploads.map((u) => <button key={u.id} className={row} onClick={() => go(`/logs/${u.id}`)}><FileSearch size={14} className="text-ink-3" /><span className="truncate">{u.filename}</span><StatusBadge status={u.status} />{u.is_demo && <DemoTag />}</button>)}</Group>}
        </div>
      </div>
    </div>,
    document.body,
  );
}

const Group = ({ label, children }: { label: string; children: ReactNode }) => (
  <div className="py-1"><p className="px-3 pb-1 text-2xs font-semibold tracking-wider text-ink-3 uppercase">{label}</p>{children}</div>
);

function useDismiss(onDismiss: () => void) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const onPointer = (event: MouseEvent) => { if (ref.current && !ref.current.contains(event.target as Node)) onDismiss(); };
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") onDismiss(); };
    document.addEventListener("mousedown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("mousedown", onPointer); document.removeEventListener("keydown", onKey); };
  }, [onDismiss]);
  return ref;
}

function Notifications() {
  const [open, setOpen] = useState(false);
  const ref = useDismiss(() => setOpen(false));
  const client = useQueryClient();
  const navigate = useNavigate();
  const query = useQuery({ queryKey: ["notifications"], queryFn: () => api<{ items: NotificationItem[]; unread: number }>("/notifications"), refetchInterval: 30_000 });
  const unread = query.data?.unread ?? 0;
  const markRead = async () => { await api("/notifications/read", { method: "POST" }); void client.invalidateQueries({ queryKey: ["notifications"] }); };
  return (
    <div ref={ref} className="relative">
      <button type="button" aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"} aria-expanded={open} onClick={() => setOpen(!open)} className="relative inline-flex size-8 items-center justify-center rounded-md text-ink-2 hover:bg-raised hover:text-ink">
        <Bell size={16} />
        {unread > 0 && <span className="tabular absolute top-0.5 right-0.5 flex h-3.5 min-w-3.5 items-center justify-center rounded-full bg-crit px-0.5 text-[9px] font-bold text-white">{unread > 9 ? "9+" : unread}</span>}
      </button>
      {open && (
        <div className="absolute top-full right-0 z-40 mt-1.5 w-[min(380px,calc(100vw-1.5rem))] overflow-hidden rounded-lg border border-line bg-card shadow-2xl animate-pop">
          <div className="flex items-center justify-between border-b border-line-soft px-3 py-2">
            <h3 className="text-sm font-semibold">Notifications</h3>
            <button type="button" disabled={!unread} onClick={() => void markRead()} className="text-xs text-cyan hover:underline disabled:text-ink-3 disabled:no-underline">Mark all read</button>
          </div>
          <div className="max-h-96 overflow-y-auto">
            {query.isLoading && <div className="space-y-2 p-3"><Skeleton /><Skeleton /></div>}
            {query.data?.items.length === 0 && <p className="p-6 text-center text-xs text-ink-2">Nothing needs your attention right now.</p>}
            {query.data?.items.map((item) => (
              <button key={item.id} type="button" onClick={() => { setOpen(false); navigate(item.link); }} className="flex w-full gap-2.5 border-b border-line-soft px-3 py-2 text-left last:border-0 hover:bg-raised">
                <span className={cn("mt-1.5 size-1.5 shrink-0 rounded-full", item.unread ? "bg-cyan" : "bg-transparent")} aria-hidden />
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1.5 text-xs font-medium text-ink">{item.title}{item.is_demo && <DemoTag />}</span>
                  <span className="block truncate text-xs text-ink-2">{item.body}</span>
                  <span className="text-2xs text-ink-3">{timeAgo(item.at)}</span>
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function AccountMenu() {
  const { me, signOut } = useAuth();
  const [open, setOpen] = useState(false);
  const ref = useDismiss(() => setOpen(false));
  if (!me) return null;
  const item = "flex w-full items-center gap-2 px-3 py-1.5 text-sm text-ink-2 hover:bg-raised hover:text-ink";
  return (
    <div ref={ref} className="relative">
      <button type="button" aria-label="Account menu" aria-expanded={open} onClick={() => setOpen(!open)} className="flex size-8 items-center justify-center rounded-full bg-raised text-xs font-semibold text-cyan ring-1 ring-line hover:ring-cyan/50">{initials(me.user.full_name)}</button>
      {open && (
        <div role="menu" className="absolute top-full right-0 z-40 mt-1.5 w-56 overflow-hidden rounded-lg border border-line bg-card py-1 shadow-2xl animate-pop">
          <div className="border-b border-line-soft px-3 pt-1 pb-2">
            <p className="truncate text-sm font-medium">{me.user.full_name}</p>
            <p className="truncate text-xs text-ink-3">{me.user.email}</p>
          </div>
          <Link role="menuitem" to="/settings" onClick={() => setOpen(false)} className={item}><UserIcon size={14} /> Profile and settings</Link>
          <button role="menuitem" type="button" onClick={() => void signOut()} className={item}><LogOut size={14} /> Log out</button>
        </div>
      )}
    </div>
  );
}

const OVERALL = { operational: { label: "All systems operational", dot: "bg-ok" }, degraded: { label: "Degraded", dot: "bg-warn" }, down: { label: "Service disruption", dot: "bg-crit" } } as Record<string, { label: string; dot: string }>;

function SystemStatus() {
  const query = useQuery({ queryKey: ["health"], queryFn: () => api<SystemHealth>("/system/health"), refetchInterval: 30_000 });
  const state = query.isError ? { label: "API unreachable", dot: "bg-crit" } : query.data ? OVERALL[query.data.overall] : { label: "Checking", dot: "bg-ink-3" };
  const problem = query.data?.components.find((c) => c.status === "down" || c.status === "degraded");
  return (
    <Link to="/" title={problem ? `${problem.name}: ${problem.detail}` : "Live status from the health checks"} className="hidden h-7 items-center gap-2 rounded-md border border-line px-2 text-xs text-ink-2 hover:text-ink xl:inline-flex">
      <span className={cn("size-1.5 rounded-full", state.dot)} aria-hidden />{state.label}
    </Link>
  );
}

function Clock() {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 30_000); return () => clearInterval(timer); }, []);
  return <time className="tabular hidden font-mono text-xs whitespace-nowrap text-ink-3 2xl:block">{formatFull(now)} {displayTimezone()}</time>;
}

function DemoBanner() {
  const { me, isAdmin } = useAuth();
  if (!me?.workspace.demo_loaded) return null;
  return (
    <div className="flex items-center justify-center gap-2 border-b border-warn/25 bg-warn/8 px-4 py-1 text-center text-xs text-[#fcd34d]">
      <DemoTag label="Demo data" />
      <span>This workspace contains synthetic data. It does not describe real security activity.</span>
      {isAdmin && <Link to="/settings?tab=workspace" className="hidden underline underline-offset-2 hover:text-white sm:inline">Manage</Link>}
    </div>
  );
}

function titleFor(pathname: string) {
  const match = NAV.find((item) => (item.to === "/" ? pathname === "/" : pathname.startsWith(item.to)));
  return match?.title ?? match?.label ?? "SentinelCore AI";
}

export function AppLayout({ children }: { children: ReactNode }) {
  const [collapsed, setCollapsedState] = useState(() => localStorage.getItem("sc:sidebar") === "collapsed");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const location = useLocation();
  const title = titleFor(location.pathname);
  const setCollapsed = (value: boolean) => { setCollapsedState(value); localStorage.setItem("sc:sidebar", value ? "collapsed" : "open"); };
  useEffect(() => { document.title = `${title} · SentinelCore AI`; }, [title]);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") { event.preventDefault(); setPaletteOpen((open) => !open); } };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);
  return (
    <div className="min-h-screen">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-card focus:p-2">Skip to content</a>
      <Sidebar collapsed={collapsed} setCollapsed={setCollapsed} mobileOpen={mobileOpen} closeMobile={() => setMobileOpen(false)} />
      <div className={cn("flex min-h-screen flex-col transition-[padding] duration-150", collapsed ? "lg:pl-14" : "lg:pl-60")}>
        <header className="sticky top-0 z-20 border-b border-line bg-bg/95 backdrop-blur">
          <div className="flex h-13 items-center gap-3 px-3 sm:px-5">
            <IconButton label="Open menu" icon={Menu} onClick={() => setMobileOpen(true)} className="lg:hidden" />
            <h1 className="truncate text-[15px] font-semibold">{title}</h1>
            <div className="flex-1" />
            <button type="button" onClick={() => setPaletteOpen(true)} aria-label="Open global search" className="flex h-8 items-center gap-2 rounded-md border border-line bg-[#0c1525] px-2.5 text-xs text-ink-3 hover:border-[#31455f] hover:text-ink-2 md:w-64">
              <Search size={14} /><span className="hidden flex-1 text-left md:block">Search everything</span>
              <kbd className="hidden rounded border border-line px-1 font-mono text-[10px] md:block">Ctrl K</kbd>
            </button>
            <SystemStatus />
            <Clock />
            <Notifications />
            <AccountMenu />
          </div>
          <DemoBanner />
        </header>
        <main id="main" className="flex-1 p-3 sm:p-5">{children}</main>
      </div>
      {paletteOpen && <CommandPalette onClose={() => setPaletteOpen(false)} />}
    </div>
  );
}

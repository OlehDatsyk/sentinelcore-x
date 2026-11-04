import { AlertTriangle, CheckCircle2, ChevronLeft, ChevronRight, Info, Loader2, Search, X, XCircle, type LucideIcon } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import { createPortal } from "react-dom";
import { errorMessage } from "../lib/api";
import { cn, EVENT_STATUS_LABEL, formatNumber, humanize, INCIDENT_STATUS_LABEL, SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_SHORT } from "../lib/format";

/* ------------------------------------------------ Buttons ------------------------------------------------ */
type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
const BUTTON: Record<ButtonVariant, string> = {
  primary: "bg-primary text-white hover:bg-primary-hover border-transparent",
  secondary: "bg-raised text-ink border-line hover:border-[#31455f] hover:bg-[#1b2a40]",
  ghost: "bg-transparent text-ink-2 border-transparent hover:text-ink hover:bg-raised",
  danger: "bg-crit/10 text-[#fca5a5] border-crit/40 hover:bg-crit/20",
};

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> { variant?: ButtonVariant; icon?: LucideIcon; loading?: boolean; size?: "sm" | "md" }

export function Button({ variant = "secondary", icon: Icon, loading, size = "md", className, children, disabled, type = "button", ...rest }: ButtonProps) {
  return (
    <button type={type} disabled={disabled || loading} className={cn("inline-flex items-center justify-center gap-1.5 rounded-md border font-medium whitespace-nowrap transition-colors disabled:opacity-50",
      size === "sm" ? "h-7 px-2.5 text-xs" : "h-8 px-3 text-sm", BUTTON[variant], className)} {...rest}>
      {loading ? <Loader2 size={14} className="animate-spin" /> : Icon ? <Icon size={14} /> : null}
      {children}
    </button>
  );
}

export function IconButton({ label, icon: Icon, className, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { label: string; icon: LucideIcon }) {
  return (
    <button type="button" aria-label={label} title={label} className={cn("inline-flex size-8 items-center justify-center rounded-md text-ink-2 transition-colors hover:bg-raised hover:text-ink", className)} {...rest}>
      <Icon size={16} />
    </button>
  );
}

/* ------------------------------------------------ Surfaces ----------------------------------------------- */
export function Card({ title, subtitle, actions, children, className, bodyClass, id }: { title?: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClass?: string; id?: string }) {
  return (
    <section id={id} className={cn("min-w-0 rounded-lg border border-line bg-card", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-line-soft px-4 py-2.5">
          <div className="min-w-0">
            {title && <h2 className="text-sm font-semibold text-ink">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-ink-2">{subtitle}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={cn(bodyClass ?? "p-4")}>{children}</div>
    </section>
  );
}

export function PageHeader({ description, actions }: { description?: ReactNode; actions?: ReactNode }) {
  if (!description && !actions) return null;
  return (
    <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
      {description ? <p className="max-w-3xl text-sm text-ink-2">{description}</p> : <span />}
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

/* ------------------------------------------------ Badges ------------------------------------------------- */
export function SeverityBadge({ severity, className, short }: { severity: string; className?: string; short?: boolean }) {
  const color = SEVERITY_COLOR[severity] ?? SEVERITY_COLOR.unknown;
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded border px-1.5 py-px text-2xs font-semibold tracking-wide whitespace-nowrap uppercase", className)}
      style={{ color, borderColor: `${color}55`, backgroundColor: `${color}14` }}>
      <span className="size-1.5 rounded-[1px]" style={{ backgroundColor: color }} aria-hidden />
      {(short ? SEVERITY_SHORT[severity] : SEVERITY_LABEL[severity]) ?? severity}
    </span>
  );
}

const STATUS_DOT: Record<string, string> = {
  new: "bg-cyan", investigating: "bg-warn", contained: "bg-primary", resolved: "bg-ok", closed: "bg-ink-3", false_positive: "bg-ink-3",
  completed: "bg-ok", failed: "bg-crit", processing: "bg-warn", queued: "bg-ink-3",
};
export function StatusBadge({ status }: { status: string }) {
  const label = EVENT_STATUS_LABEL[status] ?? INCIDENT_STATUS_LABEL[status] ?? humanize(status);
  return (
    <span className="inline-flex items-center gap-1.5 text-xs whitespace-nowrap text-ink">
      <span className={cn("size-1.5 rounded-full", STATUS_DOT[status] ?? "bg-ink-3")} aria-hidden />
      {label}
    </span>
  );
}

export function DemoTag({ label = "Demo", title = "Synthetic demonstration data, not real security activity" }: { label?: string; title?: string }) {
  return <span title={title} className="inline-flex items-center rounded-sm border border-warn/40 bg-warn/10 px-1 py-px text-[10px] leading-3 font-semibold tracking-wider text-warn uppercase">{label}</span>;
}

export function Chip({ children, tone = "neutral", title }: { children: ReactNode; tone?: "neutral" | "ok" | "warn" | "crit" | "info"; title?: string }) {
  const tones = { neutral: "border-line bg-raised text-ink-2", ok: "border-ok/35 bg-ok/10 text-[#86efac]", warn: "border-warn/40 bg-warn/10 text-[#fcd34d]", crit: "border-crit/40 bg-crit/10 text-[#fca5a5]", info: "border-cyan/35 bg-cyan/10 text-cyan" };
  return <span title={title} className={cn("inline-flex items-center gap-1 rounded border px-1.5 py-px text-2xs font-medium whitespace-nowrap", tones[tone])}>{children}</span>;
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn("font-mono text-xs", className)}>{children}</span>;
}

/* ------------------------------------------------ Forms -------------------------------------------------- */
const FIELD = "rounded-md border border-line bg-[#0c1525] text-sm text-ink placeholder:text-ink-3 transition-colors hover:border-[#31455f] focus:border-primary focus:outline-none disabled:opacity-60";

export function Field({ label, hint, error, children }: { label: string; hint?: ReactNode; error?: string; children: (id: string) => ReactNode }) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-xs font-medium text-ink-2">{label}</label>
      {children(id)}
      {error ? <p role="alert" className="mt-1 text-xs text-[#fca5a5]">{error}</p> : hint ? <p className="mt-1 text-xs text-ink-3">{hint}</p> : null}
    </div>
  );
}
/** Fields fill their container unless the caller sets a width. Utility order would otherwise decide which wins. */
const widthClass = (className?: string) => (/(^|\s)w-/.test(className ?? "") ? "" : "w-full");
export const Input = ({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) => <input className={cn(FIELD, widthClass(className), "h-8 px-2.5", className)} {...rest} />;
export const Textarea = ({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) => <textarea className={cn(FIELD, widthClass(className), "px-2.5 py-1.5", className)} {...rest} />;
export const Select = ({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) => <select className={cn(FIELD, widthClass(className), "h-8 pr-6 pl-2", className)} {...rest}>{children}</select>;

export function SearchInput({ value, onChange, placeholder, className, label }: { value: string; onChange: (value: string) => void; placeholder: string; className?: string; label?: string }) {
  return (
    <div className={cn("relative", className)}>
      <Search size={14} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-ink-3" />
      <Input aria-label={label ?? placeholder} value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} className="pr-7 pl-8" />
      {value && <button type="button" aria-label="Clear search" onClick={() => onChange("")} className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-ink-3 hover:text-ink"><X size={13} /></button>}
    </div>
  );
}

export function Segmented<T extends string>({ value, options, onChange, label }: { value: T; options: { value: T; label: string }[]; onChange: (value: T) => void; label: string }) {
  return (
    <div role="group" aria-label={label} className="inline-flex rounded-md border border-line bg-[#0c1525] p-0.5">
      {options.map((option) => (
        <button key={option.value} type="button" aria-pressed={value === option.value} onClick={() => onChange(option.value)}
          className={cn("h-6 rounded px-2.5 text-xs font-medium transition-colors", value === option.value ? "bg-raised text-ink" : "text-ink-2 hover:text-ink")}>{option.label}</button>
      ))}
    </div>
  );
}

export function Tabs<T extends string>({ value, tabs, onChange }: { value: T; tabs: { value: T; label: string; icon?: LucideIcon }[]; onChange: (value: T) => void }) {
  return (
    <div role="tablist" className="mb-4 flex gap-1 overflow-x-auto border-b border-line">
      {tabs.map((tab) => (
        <button key={tab.value} role="tab" type="button" aria-selected={value === tab.value} onClick={() => onChange(tab.value)}
          className={cn("-mb-px inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-sm font-medium whitespace-nowrap transition-colors", value === tab.value ? "border-cyan text-ink" : "border-transparent text-ink-2 hover:text-ink")}>
          {tab.icon && <tab.icon size={14} />}{tab.label}
        </button>
      ))}
    </div>
  );
}

export function Switch({ checked, onChange, label, disabled }: { checked: boolean; onChange: (value: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled} onClick={() => onChange(!checked)}
      className={cn("relative inline-flex h-[18px] w-8 shrink-0 rounded-full border transition-colors disabled:opacity-50", checked ? "border-primary bg-primary" : "border-line bg-raised")}>
      <span className={cn("absolute top-0.5 size-3 rounded-full bg-white transition-transform", checked ? "translate-x-[15px]" : "translate-x-0.5")} />
    </button>
  );
}

/* ------------------------------------------------ Feedback ----------------------------------------------- */
export const Skeleton = ({ className }: { className?: string }) => <div className={cn("skeleton h-4", className)} aria-hidden />;

export function TableSkeleton({ rows = 8 }: { rows?: number }) {
  return <div className="space-y-2.5 p-4" role="status" aria-label="Loading">{Array.from({ length: rows }, (_, index) => <Skeleton key={index} className="h-5 w-full" />)}</div>;
}

export function EmptyState({ icon: Icon = Info, title, children, action }: { icon?: LucideIcon; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center px-6 py-10 text-center">
      <div className="mb-3 flex size-10 items-center justify-center rounded-lg border border-line bg-raised text-ink-2"><Icon size={18} /></div>
      <p className="text-sm font-medium text-ink">{title}</p>
      {children && <div className="mt-1 max-w-md text-xs text-ink-2">{children}</div>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

export function ErrorState({ error, retry, compact }: { error: unknown; retry?: () => void; compact?: boolean }) {
  return (
    <div role="alert" className={cn("flex flex-col items-center text-center", compact ? "px-4 py-5" : "px-6 py-10")}>
      <AlertTriangle size={18} className="mb-2 text-warn" />
      <p className="text-sm font-medium text-ink">This could not be loaded</p>
      <p className="mt-1 max-w-md text-xs text-ink-2">{errorMessage(error)}</p>
      {retry && <Button size="sm" className="mt-3" onClick={retry}>Try again</Button>}
    </div>
  );
}

export function Notice({ tone = "info", title, children, action }: { tone?: "info" | "warn" | "crit" | "ok"; title?: string; children: ReactNode; action?: ReactNode }) {
  const styles = { info: "border-cyan/25 bg-cyan/5", warn: "border-warn/35 bg-warn/5", crit: "border-crit/40 bg-crit/5", ok: "border-ok/30 bg-ok/5" };
  const icons = { info: <Info size={15} className="mt-px text-cyan" />, warn: <AlertTriangle size={15} className="mt-px text-warn" />, crit: <XCircle size={15} className="mt-px text-crit" />, ok: <CheckCircle2 size={15} className="mt-px text-ok" /> };
  return (
    <div className={cn("flex gap-2.5 rounded-md border px-3 py-2", styles[tone])}>
      {icons[tone]}
      <div className="min-w-0 flex-1 text-xs text-ink-2">{title && <p className="mb-0.5 font-semibold text-ink">{title}</p>}{children}</div>
      {action}
    </div>
  );
}

export function HelpTip({ text }: { text: ReactNode }) {
  return (
    <span className="group relative inline-flex align-middle">
      <button type="button" aria-label="More information" className="text-ink-3 hover:text-ink-2"><Info size={13} /></button>
      <span role="tooltip" className="pointer-events-none absolute top-full left-1/2 z-40 mt-1.5 hidden w-64 -translate-x-1/2 rounded-md border border-line bg-raised px-2.5 py-2 text-left text-xs font-normal text-ink-2 shadow-xl group-focus-within:block group-hover:block">{text}</span>
    </span>
  );
}

export function Pagination({ page, pageSize, total, onChange }: { page: number; pageSize: number; total: number; onChange: (page: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  return (
    <div className="flex items-center justify-between gap-3 border-t border-line-soft px-4 py-2 text-xs text-ink-2">
      <span className="tabular">{formatNumber(from)}-{formatNumber(Math.min(page * pageSize, total))} of {formatNumber(total)}</span>
      <div className="flex items-center gap-1">
        <IconButton label="Previous page" icon={ChevronLeft} disabled={page <= 1} onClick={() => onChange(page - 1)} className="size-7 disabled:opacity-30" />
        <span className="tabular px-1">Page {page} of {formatNumber(pages)}</span>
        <IconButton label="Next page" icon={ChevronRight} disabled={page >= pages} onClick={() => onChange(page + 1)} className="size-7 disabled:opacity-30" />
      </div>
    </div>
  );
}

/* ------------------------------------------------ Overlays ----------------------------------------------- */
function useOverlay(onClose: () => void) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    ref.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") { event.stopPropagation(); onClose(); }
      if (event.key === "Tab" && ref.current) {
        const focusable = ref.current.querySelectorAll<HTMLElement>('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])');
        if (!focusable.length) return;
        const first = focusable[0], last = focusable[focusable.length - 1];
        if (event.shiftKey && (document.activeElement === first || document.activeElement === ref.current)) { event.preventDefault(); last.focus(); }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
      }
    };
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("keydown", onKey); previous?.focus?.(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return ref;
}

export function Modal({ title, description, onClose, children, footer, width = "max-w-lg" }: { title: string; description?: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; width?: string }) {
  const ref = useOverlay(onClose);
  return createPortal(
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-[#04070e]/75 p-4 pt-[8vh] animate-fade" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-label={title} className={cn("w-full rounded-lg border border-line bg-card shadow-2xl outline-none animate-pop", width)}>
        <header className="flex items-start justify-between gap-3 border-b border-line-soft px-4 py-3">
          <div><h2 className="text-sm font-semibold">{title}</h2>{description && <p className="mt-0.5 text-xs text-ink-2">{description}</p>}</div>
          <IconButton label="Close" icon={X} onClick={onClose} className="-mt-1 -mr-1 size-7" />
        </header>
        <div className="p-4">{children}</div>
        {footer && <footer className="flex justify-end gap-2 border-t border-line-soft px-4 py-3">{footer}</footer>}
      </div>
    </div>,
    document.body,
  );
}

export function Drawer({ title, onClose, children, actions }: { title: ReactNode; onClose: () => void; children: ReactNode; actions?: ReactNode }) {
  const ref = useOverlay(onClose);
  return createPortal(
    <div className="fixed inset-0 z-40 flex justify-end bg-[#04070e]/60 animate-fade" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" className="flex h-full w-full max-w-2xl flex-col border-l border-line bg-sidebar shadow-2xl outline-none animate-slide">
        <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
          <div className="min-w-0 flex-1">{title}</div>
          {actions}
          <IconButton label="Close panel" icon={X} onClick={onClose} className="size-7" />
        </header>
        <div className="flex-1 overflow-y-auto">{children}</div>
      </div>
    </div>,
    document.body,
  );
}

export function ConfirmDialog({ title, children, confirmLabel = "Delete", onConfirm, onCancel, loading }: { title: string; children: ReactNode; confirmLabel?: string; onConfirm: () => void; onCancel: () => void; loading?: boolean }) {
  return (
    <Modal title={title} onClose={onCancel} width="max-w-md" footer={<><Button onClick={onCancel}>Cancel</Button><Button variant="danger" loading={loading} onClick={onConfirm}>{confirmLabel}</Button></>}>
      <div className="text-sm text-ink-2">{children}</div>
    </Modal>
  );
}

/* ------------------------------------------------ Toasts ------------------------------------------------- */
interface Toast { id: number; tone: "ok" | "crit" | "info"; message: string }
const ToastContext = createContext<{ show: (message: string, tone?: Toast["tone"]) => void } | null>(null);
let nextToastId = 1;

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const dismiss = useCallback((id: number) => setToasts((items) => items.filter((toast) => toast.id !== id)), []);
  const show = useCallback((message: string, tone: Toast["tone"] = "ok") => {
    const id = nextToastId++;
    setToasts((items) => [...items.slice(-3), { id, tone, message }]);
    setTimeout(() => dismiss(id), tone === "crit" ? 7000 : 4000);
  }, [dismiss]);
  const value = useMemo(() => ({ show }), [show]);
  return (
    <ToastContext.Provider value={value}>
      {children}
      <div aria-live="polite" className="fixed right-4 bottom-4 z-[60] flex w-[min(360px,calc(100vw-2rem))] flex-col gap-2">
        {toasts.map((toast) => (
          <div key={toast.id} role="status" className="flex items-start gap-2 rounded-md border border-line bg-raised px-3 py-2 text-sm shadow-xl animate-pop">
            {toast.tone === "ok" ? <CheckCircle2 size={15} className="mt-0.5 text-ok" /> : toast.tone === "crit" ? <XCircle size={15} className="mt-0.5 text-crit" /> : <Info size={15} className="mt-0.5 text-cyan" />}
            <span className="min-w-0 flex-1 break-words">{toast.message}</span>
            <button type="button" aria-label="Dismiss" onClick={() => dismiss(toast.id)} className="text-ink-3 hover:text-ink"><X size={13} /></button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  const context = useContext(ToastContext);
  if (!context) throw new Error("useToast must be used inside ToastProvider");
  return context;
}

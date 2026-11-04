import type { Severity } from "./types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const SEVERITY_LABEL: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Informational", informational: "Informational", unknown: "Unknown", undetermined: "Undetermined" };
export const SEVERITY_SHORT: Record<string, string> = { ...SEVERITY_LABEL, info: "Info", informational: "Info" };
export const SEVERITY_COLOR: Record<string, string> = { critical: "#ef4444", high: "#fb923c", medium: "#fde047", low: "#3b82f6", info: "#94a3b8", informational: "#94a3b8", unknown: "#7c8ba1", undetermined: "#7c8ba1" };
export const EVENT_STATUS_LABEL: Record<string, string> = { new: "New", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive" };
export const INCIDENT_STATUSES = ["new", "investigating", "contained", "resolved", "closed"] as const;
export const INCIDENT_STATUS_LABEL: Record<string, string> = { new: "New", investigating: "Investigating", contained: "Contained", resolved: "Resolved", closed: "Closed" };
export const ANALYSIS_LABEL: Record<string, string> = { not_analyzed: "Not analysed", ai_analyzed: "AI analysed", demo_analyzed: "Rule summary" };
export const REPORT_LABEL: Record<string, string> = { security_overview: "Security Overview", threat_analysis: "Threat Analysis", log_analysis: "Log Analysis", incident_investigation: "Incident Investigation", activity_summary: "Security Activity Summary" };

let zone = "UTC";

export function setDisplayTimezone(value: string) {
  try {
    new Intl.DateTimeFormat("en-GB", { timeZone: value });
    zone = value;
  } catch {
    zone = "UTC";
  }
}
export const displayTimezone = () => zone;

const part = (options: Intl.DateTimeFormatOptions) => (value: string | number | Date) => new Intl.DateTimeFormat("en-GB", { timeZone: zone, ...options }).format(new Date(value));

export const formatDateTime = part({ day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
export const formatDate = part({ day: "2-digit", month: "short", year: "numeric" });
export const formatShortTime = part({ hour: "2-digit", minute: "2-digit", hour12: false });
export const formatDayHour = part({ day: "2-digit", month: "short", hour: "2-digit", hour12: false });
export const formatDay = part({ day: "2-digit", month: "short" });
export const formatFull = part({ day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });

export function timeAgo(value: string | number, now: number = Date.now()): string {
  const seconds = Math.max(0, Math.round((now - new Date(value).getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export const formatNumber = (value: number) => new Intl.NumberFormat("en-GB").format(value);

export function initials(name: string): string {
  return name.split(/\s+/).filter(Boolean).slice(0, 2).map((word) => word[0]?.toUpperCase()).join("") || "?";
}

export const cn = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(" ");
export const humanize = (value: string) => value.replace(/[_.]/g, " ").replace(/^\w/, (c) => c.toUpperCase());

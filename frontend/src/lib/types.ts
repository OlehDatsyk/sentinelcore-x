export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Page<T> { items: T[]; total: number; page: number; page_size: number }
export interface Workspace { id: string; name: string; timezone: string; retention_days: number; ai_provider: string; demo_loaded: boolean }
export interface User { id: string; email: string; full_name: string; job_title: string | null; role: string; is_active: boolean; last_login_at: string | null; created_at: string }
export interface Me { user: User; workspace: Workspace }
export interface UserBrief { id: string; full_name: string; email: string }

export interface SecurityEvent {
  id: string; ref: string; occurred_at: string; source: string; ingest_channel: string; category: string; event_type: string;
  source_ip: string | null; destination_ip: string | null; username: string | null; severity: Severity; status: string;
  analysis_status: string; description: string; country_code: string | null; is_demo: boolean; upload_id: string | null;
}
export interface RiskAssessment { score: number; level: string; factors: { label: string; points: number }[]; method: string }
export interface AIAnalysis {
  id: string; subject_type: string; subject_id: string; mode: "live" | "demo"; provider: string; model: string;
  content: Record<string, unknown>; input_tokens: number | null; output_tokens: number | null; created_at: string;
}
export interface EventDetail extends SecurityEvent {
  evidence: Record<string, unknown>; risk: RiskAssessment; related: SecurityEvent[]; next_steps: string[];
  ai_analysis: AIAnalysis | null; incidents: { id: string; ref: string; title: string }[];
}

export interface Trend { current: number; previous: number; change_pct: number | null }
export interface DashboardSummary {
  total_events: Trend; active_threats: Trend; critical_incidents: { current: number; new_this_week: number };
  protected_assets: { current: number; critical: number };
  security_score: Trend & { factors: { label: string; value: number; penalty: number }[] }; contains_demo: boolean;
}
export type TimePoint = { ts: number } & Record<Severity, number>;
export interface TimeSeries { range: string; step_seconds: number; points: TimePoint[] }
export interface GeoCountry { country_code: string; events: number; high_severity: number; demo: boolean }
export interface GeoActivity { countries: GeoCountry[]; events_without_location: number; contains_demo: boolean }
export interface HealthComponent { key: string; name: string; status: "operational" | "degraded" | "down" | "idle" | "demo"; detail: string }
export interface SystemHealth { overall: string; checked_at: string; components: HealthComponent[]; ai_mode: "live" | "demo"; ai_provider: string | null; ai_model: string | null }

export interface Upload {
  id: string; filename: string; size_bytes: number; sha256: string; detected_format: string | null; status: "queued" | "processing" | "completed" | "failed";
  progress: number; error_message: string | null; is_demo: boolean; created_at: string; completed_at: string | null;
}
export interface Finding {
  id: string; title: string; severity: Severity; classification: "confirmed_observation" | "suspicious_indicator"; category: string; description: string;
  possible_explanation: string; recommendation: string; count: number; first_seen: string | null; last_seen: string | null;
  samples: { line: number; text: string }[]; source_ip?: string; usernames?: string[];
}
export interface IpStat { ip: string; records: number; auth_failures: number; suspicious: number; as_source: number; as_destination: number; internal: boolean }
export interface LogResult {
  total_records: number; parsed_records: number; unparsed_records: number; suspicious_records: number; auth_failures: number; fields_detected: string[];
  severity_distribution: Record<Severity, number>; top_ips: IpStat[]; timeline: { ts: number; step: number; total: number; suspicious: number; auth_failures: number }[];
  findings: Finding[]; repeated_events: { template: string; count: number }[]; first_event_at: string | null; last_event_at: string | null;
}
export interface UploadDetail extends Upload { result: LogResult | null; ai_analysis: AIAnalysis | null }

export interface Incident {
  id: string; ref: string; title: string; description: string; severity: Severity; status: string; assignee: UserBrief | null; is_demo: boolean;
  created_at: string; updated_at: string; event_count: number;
}
export interface IncidentDetail extends Incident {
  notes: { id: string; body: string; author: UserBrief | null; created_at: string }[];
  activity: { id: string; action: string; detail: string; actor: UserBrief | null; created_at: string }[];
  events: SecurityEvent[];
}

export interface Indicator { id: string; indicator_type: string; value: string; risk_level: string; source: string; description: string | null; tags: string[]; is_demo: boolean; created_at: string }
export interface IntelSource {
  provider: string; status: string; verified: boolean; sample?: boolean; risk?: string; summary?: string;
  data?: Record<string, unknown> & { workspace_events?: { id: string; ref: string; severity: Severity; event_type: string; occurred_at: string; is_demo: boolean }[] };
}
export interface Lookup {
  id: string; indicator_type: string; value: string; risk_level: string; mode: "live" | "demo" | "local"; created_at: string;
  results: { sources: IntelSource[]; note: string; providers_configured: string[] };
}
export interface IntelStatus { virustotal: boolean; abuseipdb: boolean; live: boolean; sample_indicators: { indicator_type: string; value: string }[] }

export interface AnalystAnswer {
  summary: string; evidence: string[]; risk_level: string; risk_assessment: string; possible_explanation: string; recommended_actions: string[];
  missing_information: string[]; confidence: string; confidence_and_limitations: string;
}
export interface Conversation { id: string; title: string; context_type: string | null; context_id: string | null; context_label: string | null; created_at: string; updated_at: string }
export interface ChatMessage {
  id: string; role: "user" | "assistant"; content: string; structured: AnalystAnswer | null; mode: "live" | "demo" | null; provider: string | null; model: string | null;
  input_tokens: number | null; output_tokens: number | null; created_at: string;
}
export interface ConversationDetail extends Conversation { messages: ChatMessage[] }
export interface AIStatus {
  mode: "live" | "demo"; state: string; provider: string | null; model: string | null; last_call: { ok: boolean; kind: string | null; at: string } | null;
  usage: { input_tokens: number; output_tokens: number; live_responses: number };
}

export interface ReportSummary {
  id: string; report_type: string; title: string; parameters: Record<string, unknown>; contains_demo: boolean; created_at: string; created_by: UserBrief | null;
}
export interface EvidenceRow { ref: string; time: string | null; severity: string; type: string; source_ip: string | null; destination_ip: string | null; status: string; description: string; demo: boolean }
export interface ReportDetail extends ReportSummary {
  content: {
    workspace: string; title: string; generated_at: string; period_days: number; executive_summary: string; technical_findings: string[];
    severity_breakdown: Record<Severity, number>; evidence: EvidenceRow[]; recommendations: string[]; limitations: string[]; sections: { title: string; items: string[] }[];
  };
}

export interface IntegrationView {
  provider: string; name: string; kind: "ai" | "intel"; description: string; enabled: boolean; configured: boolean; key_source: "workspace" | "environment" | null;
  key_hint: string | null; model: string | null; last_tested_at: string | null; last_test_ok: boolean | null; last_test_message: string | null;
}
export interface IntegrationList { providers: IntegrationView[]; ingest: { enabled: boolean; key_hint: string | null; endpoint: string } }

export interface Asset { id: string; name: string; asset_type: string; ip_address: string | null; criticality: string; owner: string | null; is_demo: boolean; created_at: string }
export interface AuditRow { id: string; actor_email: string | null; action: string; target_type: string | null; target_id: string | null; ip_address: string | null; details: Record<string, unknown>; created_at: string }
export interface SessionRow { id: string; created_at: string; last_seen_at: string; expires_at: string; ip_address: string | null; user_agent: string | null; current: boolean }
export interface NotificationItem { id: string; kind: string; severity: Severity; title: string; body: string; at: string; link: string; is_demo: boolean; unread: boolean }
export interface SearchResults {
  events: { id: string; ref: string; description: string; severity: Severity; is_demo: boolean }[];
  incidents: { id: string; ref: string; title: string; severity: Severity; status: string; is_demo: boolean }[];
  indicators: { id: string; value: string; indicator_type: string; risk_level: string; is_demo: boolean }[];
  uploads: { id: string; filename: string; status: string; is_demo: boolean }[];
}

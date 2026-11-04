import { Bot, FlaskConical } from "lucide-react";
import type { ReactNode } from "react";
import { formatFull, formatNumber, humanize } from "../lib/format";
import type { AnalystAnswer } from "../lib/types";
import { Chip, SeverityBadge } from "./ui";

const CONFIDENCE_TONE: Record<string, "ok" | "warn" | "neutral"> = { high: "ok", medium: "warn", low: "neutral" };

export function ModeLabel({ mode, provider, model, inputTokens, outputTokens, at }: { mode: string | null; provider?: string | null; model?: string | null; inputTokens?: number | null; outputTokens?: number | null; at?: string }) {
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-2xs text-ink-3">
      {mode === "live" ? (
        <Chip tone="info"><Bot size={11} /> AI generated · {provider} · {model}</Chip>
      ) : (
        <Chip tone="warn" title="No AI model was called. This text comes from fixed rules applied to workspace records."><FlaskConical size={11} /> Demonstration mode · no AI model used</Chip>
      )}
      {inputTokens != null && <span className="tabular">{formatNumber(inputTokens)} in / {formatNumber(outputTokens ?? 0)} out tokens</span>}
      {at && <span>{formatFull(at)}</span>}
    </div>
  );
}

function Section({ index, title, children }: { index: number; title: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[20px_1fr] gap-x-2">
      <span className="tabular pt-px font-mono text-2xs text-ink-3">{index}</span>
      <div className="min-w-0">
        <h4 className="mb-1 text-xs font-semibold text-ink">{title}</h4>
        <div className="text-sm leading-relaxed break-words text-ink-2">{children}</div>
      </div>
    </div>
  );
}

const List = ({ items, ordered }: { items: string[]; ordered?: boolean }) => {
  const Tag = ordered ? "ol" : "ul";
  return <Tag className={`space-y-1 ${ordered ? "list-decimal" : "list-disc"} pl-4 marker:text-ink-3`}>{items.map((item, index) => <li key={index}>{item}</li>)}</Tag>;
};

/** The six-part analyst response. Rendered as plain text, so model output can never inject markup. */
export function AnalystAnswerView({ answer }: { answer: AnalystAnswer }) {
  return (
    <div className="space-y-3.5">
      <Section index={1} title="Summary"><p className="text-ink">{answer.summary}</p></Section>
      <Section index={2} title="Evidence">{answer.evidence.length ? <List items={answer.evidence} /> : <p>No supporting records were found.</p>}</Section>
      <Section index={3} title="Risk Assessment">
        <div className="mb-1"><SeverityBadge severity={answer.risk_level} /></div>
        <p>{answer.risk_assessment}</p>
      </Section>
      <Section index={4} title="Possible Explanation"><p>{answer.possible_explanation}</p></Section>
      <Section index={5} title="Recommended Actions">{answer.recommended_actions.length ? <List ordered items={answer.recommended_actions} /> : <p>None at this time.</p>}</Section>
      <Section index={6} title="Confidence and Limitations">
        <div className="mb-1"><Chip tone={CONFIDENCE_TONE[answer.confidence] ?? "neutral"}>{humanize(answer.confidence)} confidence</Chip></div>
        <p>{answer.confidence_and_limitations}</p>
        {answer.missing_information.length > 0 && <div className="mt-1.5"><p className="mb-0.5 text-xs font-medium text-ink">Missing information</p><List items={answer.missing_information} /></div>}
      </Section>
    </div>
  );
}

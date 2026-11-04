import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AnalystAnswerView, ModeLabel } from "../components/AIResult";
import { SeverityBars } from "../components/charts";
import { ConfirmDialog, DemoTag, Pagination, SeverityBadge } from "../components/ui";
import { buildQuery } from "../lib/api";
import { formatBytes, initials, setDisplayTimezone, timeAgo } from "../lib/format";
import { validateFile } from "../pages/Logs";

const ANSWER = {
  summary: "Summary text", evidence: ["EVT-1 evidence"], risk_level: "high", risk_assessment: "Risk text", possible_explanation: "Explanation text",
  recommended_actions: ["Do this"], missing_information: ["VPN logs"], confidence: "low", confidence_and_limitations: "Limit text",
};

describe("format helpers", () => {
  it("formats bytes", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(3 * 1024 * 1024)).toBe("3.0 MB");
  });
  it("builds initials", () => {
    expect(initials("Jordan Reyes")).toBe("JR");
    expect(initials("")).toBe("?");
  });
  it("describes elapsed time", () => {
    const now = Date.parse("2026-01-01T12:00:00Z");
    expect(timeAgo("2026-01-01T11:59:30Z", now)).toBe("30s ago");
    expect(timeAgo("2026-01-01T11:00:00Z", now)).toBe("1h ago");
    expect(timeAgo("2025-12-30T12:00:00Z", now)).toBe("2d ago");
  });
  it("falls back to UTC for an invalid time zone", () => {
    expect(() => setDisplayTimezone("Not/AZone")).not.toThrow();
  });
});

describe("api query builder", () => {
  it("skips empty values and repeats arrays", () => {
    expect(buildQuery({ q: "", page: 2, severity: ["high", "low"], missing: undefined, none: null })).toBe("?page=2&severity=high&severity=low");
    expect(buildQuery()).toBe("");
  });
  it("encodes values", () => {
    expect(buildQuery({ q: "a b&c" })).toBe("?q=a+b%26c");
  });
});

describe("client-side upload validation", () => {
  const file = (name: string, size = 10) => { const f = new File(["x"], name); Object.defineProperty(f, "size", { value: size }); return f; };
  it("accepts supported files", () => {
    for (const name of ["a.log", "a.txt", "A.CSV", "a.json"]) expect(validateFile(file(name))).toBeNull();
  });
  it("rejects unsupported, empty and oversized files", () => {
    expect(validateFile(file("a.exe"))).toMatch(/unsupported/);
    expect(validateFile(file("noextension"))).toMatch(/unsupported/);
    expect(validateFile(file("a.log", 0))).toMatch(/empty/);
    expect(validateFile(file("a.log", 26 * 1024 * 1024))).toMatch(/25 MB/);
  });
});

describe("labels that keep data honest", () => {
  it("shows demonstration mode when no model was used", () => {
    render(<ModeLabel mode="demo" />);
    expect(screen.getByText(/no AI model used/i)).toBeInTheDocument();
  });
  it("names the provider and model for live output", () => {
    render(<ModeLabel mode="live" provider="anthropic" model="claude-opus-5-5" inputTokens={100} outputTokens={20} />);
    expect(screen.getByText(/AI generated/)).toHaveTextContent("anthropic");
    expect(screen.getByText(/100 in \/ 20 out tokens/)).toBeInTheDocument();
    expect(screen.queryByText(/no AI model used/i)).not.toBeInTheDocument();
  });
  it("renders the demo tag", () => {
    render(<DemoTag />);
    expect(screen.getByText("Demo")).toHaveAttribute("title", expect.stringContaining("Synthetic"));
  });
});

describe("analyst answer", () => {
  it("shows all six required sections", () => {
    render(<AnalystAnswerView answer={ANSWER} />);
    for (const title of ["Summary", "Evidence", "Risk Assessment", "Possible Explanation", "Recommended Actions", "Confidence and Limitations"]) {
      expect(screen.getByRole("heading", { name: title })).toBeInTheDocument();
    }
  });
  it("renders model output as text, never as markup", () => {
    const { container } = render(<AnalystAnswerView answer={{ ...ANSWER, summary: "<img src=x onerror=alert(1)>" }} />);
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
  });
});

describe("shared components", () => {
  it("labels severity with text, not colour alone", () => {
    render(<SeverityBadge severity="info" />);
    expect(screen.getByText("Informational")).toBeInTheDocument();
  });
  it("shows severity bar values and percentages", () => {
    render(<SeverityBars counts={{ critical: 1, high: 1, medium: 0, low: 2, info: 0 }} />);
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getAllByText("25%")).toHaveLength(2);
    expect(screen.getByText("50%")).toBeInTheDocument();
  });
  it("paginates and disables at the edges", () => {
    const onChange = vi.fn();
    render(<Pagination page={1} pageSize={10} total={25} onChange={onChange} />);
    expect(screen.getByText("1-10 of 25")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Previous page" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(onChange).toHaveBeenCalledWith(2);
  });
  it("confirm dialog requires an explicit choice", () => {
    const onConfirm = vi.fn();
    const onCancel = vi.fn();
    render(<ConfirmDialog title="Delete it?" onConfirm={onConfirm} onCancel={onCancel}>Body</ConfirmDialog>);
    expect(onConfirm).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(onConfirm).toHaveBeenCalledOnce();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledOnce();
  });
});

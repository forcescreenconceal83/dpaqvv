// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
import type { Finding, ScanStatus, Severity } from "@/types";

export const repoSlug = (url: string) =>
  url.replace(/^https?:\/\/(www\.)?github\.com\//, "").replace(/\.git$/, "").replace(/\/$/, "");

export const isGithubRepoUrl = (url: string) =>
  /^https?:\/\/(www\.)?github\.com\/[\w.-]+\/[\w.-]+\/?$/.test(url.trim());

export const fmtUsd = (n: number | undefined) =>
  n == null ? "—" : n < 0.01 ? `$${n.toFixed(4)}` : `$${n.toFixed(3)}`;

export const fmtDuration = (ms: number | undefined) =>
  !ms ? "—" : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;

export const fmtTime = (iso: string) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? ""
    : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
};

export const fmtRelative = (iso: string) => {
  const diff = Date.now() - new Date(iso).getTime();
  if (Number.isNaN(diff)) return "";
  const m = Math.round(diff / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  return new Date(iso).toLocaleDateString();
};

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

/** Tailwind text color per severity: breach for Shor-level danger, brass for classical weakness. */
export const severityTone: Record<Severity, string> = {
  critical: "text-breach",
  high: "text-breach/80",
  medium: "text-brass",
  low: "text-mist",
  info: "text-mist",
};

export const STATUS_LABEL: Record<ScanStatus, string> = {
  queued: "Queued",
  scanning: "Scanning",
  analyzing: "AI analysing",
  fixing: "Fixing",
  done: "Complete",
  error: "Failed",
};

export const WAVE_LABEL = {
  1: "Wave 1 · Auto-fix now",
  2: "Wave 2 · High-risk asymmetric",
  3: "Wave 3 · Scheduled",
} as const;

export const PROFILE_LABEL: Record<string, string> = {
  NIST_PQC: "NIST IR 8547",
  CNSA_2_0: "NSA CNSA 2.0",
  EU_PQC: "EU hybrid",
  nist_8547: "NIST IR 8547",
  cnsa_2_0: "NSA CNSA 2.0",
};

/** Map a readiness score to the brass → lattice → seaglass temperature. */
export function scoreColor(score: number | null | undefined) {
  if (score == null) return "var(--color-mist)";
  if (score < 50) return "var(--color-breach)";
  if (score < 70) return "var(--color-brass)";
  return "var(--color-seaglass)";
}

/** Map backend language names to shiki grammar ids. */
export function shikiLang(language: string) {
  const l = language.toLowerCase();
  if (["python", "py"].includes(l)) return "python";
  if (["javascript", "js", "node"].includes(l)) return "javascript";
  if (["typescript", "ts"].includes(l)) return "typescript";
  if (["java"].includes(l)) return "java";
  if (["go", "golang"].includes(l)) return "go";
  if (["yaml", "yml"].includes(l)) return "yaml";
  if (["json"].includes(l)) return "json";
  if (["markdown", "md"].includes(l)) return "markdown";
  return "text";
}

/** A fix only counts as verified once both checks passed and it was not reverted. */
export function isVerified(f: Finding) {
  const v = f.verification_json;
  return v.syntax_ok === true && v.rescan_clean === true && !v.reverted && v.sandbox_ok !== false;
}

/**
 * First line number of `code_snippet`. The backend scanner sends the finding with up to
 * 3 lines of leading context (scanner/engine.py `_snippet`), so the snippet does not start
 * at `line_start`.
 */
export function snippetStartLine(f: Finding) {
  const lines = f.code_snippet.split("\n").length;
  const span = Math.max(1, f.line_end - f.line_start + 1);
  return lines > span ? Math.max(1, f.line_start - 3) : f.line_start;
}

/** Split a path so the file name always stays visible when the directory is truncated. */
export function splitPath(path: string) {
  const i = path.lastIndexOf("/");
  return i < 0 ? { dir: "", base: path } : { dir: path.slice(0, i + 1), base: path.slice(i + 1) };
}

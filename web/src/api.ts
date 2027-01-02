export type Status = "new" | "investigating" | "true_positive" | "false_positive";
export type Level = "low" | "medium" | "high" | "critical";

export interface Summary {
  id: string; title: string; host: string; severity: Level; score: number; start: string;
  status: Status; source: string; findings: number;
}
export interface Process { id: string; image: string; command: string; user: string; time: string; parent: string }
export interface Finding {
  rule: string; title: string; level: Level; author: string; description: string; tactics: string[];
  techniques: string[]; process: string; time: string; record: number; event_id: number; channel: string;
  data: Record<string, string>;
}
export interface Case extends Omit<Summary, "findings"> {
  end: string; tactics: string[]; techniques: string[]; processes: Process[]; findings: Finding[];
  total_findings: number; history: { status: Status; note: string; at: string }[];
}
export interface Mute { id: number; rule_id: string; image: string; title: string }

// The public copy holds the sample only, so it must not promise what the installed one does.
export const HOSTED = !["localhost", "127.0.0.1", "[::1]"].includes(window.location.hostname);
export const STATUS: Record<Status, string> = {
  new: "Not reviewed", investigating: "Investigating", true_positive: "True positive", false_positive: "False positive",
};
export const RANK: Record<Level, number> = { low: 1, medium: 2, high: 3, critical: 4 };
export const basename = (path: string) => path.split(/[\\/]/).pop() || "unknown";

export async function call<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const form = body instanceof FormData;
  const response = await fetch(path, {
    method,
    body: form ? body : body ? JSON.stringify(body) : undefined,
    headers: body && !form ? { "Content-Type": "application/json" } : undefined,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : `Request failed (${response.status})`);
  return data as T;
}

import { basename, RANK, type Finding, type Level, type Process } from "./api";

export const LEFT = 96; // room for parents whose start was not logged
export const LANE = 52;
export const TOP = 34;
const KNOT_GAP = 26;

const seconds = (time: string) => Date.parse(`${time.slice(0, 19).replace(" ", "T")}Z`) / 1000 || 0;

export interface Thread { id: string; name: string; process: Process; y: number; from: number; to: number; parent: number | null }
export interface Knot { key: string; x: number; y: number; level: Level; thread: string; findings: number[] }

/**
 * Time runs left to right. Quiet stretches are squeezed (by the logarithm of their length), so a burst of
 * activity and a ten minute pause both stay readable.
 */
export function weave(processes: Process[], findings: Finding[], width: number) {
  const times = [...new Set([...processes.map((p) => p.time), ...findings.map((f) => f.time)].filter(Boolean))].sort();
  const at: number[] = [0];
  for (let i = 1; i < times.length; i++) at.push(at[i - 1] + 1 + Math.log1p(Math.max(seconds(times[i]) - seconds(times[i - 1]), 0)));
  const span = at[at.length - 1] || 1;
  const usable = width - LEFT - 150;
  const xOf = new Map(times.map((t, i) => [t, LEFT + (at[i] / span) * usable]));
  const x = (time: string) => xOf.get(time) ?? LEFT;

  // Parents first, each followed by its children, so a branch never crosses far.
  const ids = new Set(processes.map((p) => p.id));
  const order: Process[] = [];
  const visit = (p: Process) => {
    if (order.includes(p)) return;
    order.push(p);
    processes.filter((c) => c.parent === p.id).sort((a, b) => a.time.localeCompare(b.time)).forEach(visit);
  };
  processes.filter((p) => !ids.has(p.parent) || p.parent === p.id).forEach(visit);
  processes.forEach(visit);

  const knots: Knot[] = [];
  const threads: Thread[] = order.map((p, row) => {
    const y = TOP + row * LANE;
    const mine = findings.map((f, i) => ({ f, i })).filter(({ f }) => f.process === p.id);
    const from = p.time ? x(p.time) : 20;
    let last: Knot | undefined;
    for (const { f, i } of mine) {
      const px = Math.max(x(f.time), from);
      if (last && px - last.x < KNOT_GAP) {
        last.findings.push(i);
        if (RANK[f.level] > RANK[last.level]) last.level = f.level;
      } else {
        last = { key: `${p.id}-${i}`, x: px, y, level: f.level, thread: p.id, findings: [i] };
        knots.push(last);
      }
    }
    const parent = order.findIndex((o) => o.id === p.parent && o.id !== p.id);
    return { id: p.id, name: basename(p.image), process: p, y, from, to: from, parent: parent < 0 ? null : TOP + parent * LANE };
  });
  // A thread runs until the last thing it did, including starting a child.
  for (const thread of threads) {
    const ends = [
      ...knots.filter((k) => k.thread === thread.id).map((k) => k.x),
      ...threads.filter((c) => c.process.parent === thread.id).map((c) => c.from - 26),
    ];
    thread.to = Math.max(thread.from + 40, ...ends);
  }

  const timeAt = (px: number) => {
    let best = times[0] ?? "";
    for (const t of times) if (x(t) <= px + 0.5) best = t;
    return best.slice(11, 19);
  };
  return { threads, knots, x, timeAt, height: TOP + Math.max(order.length, 1) * LANE - 20 };
}

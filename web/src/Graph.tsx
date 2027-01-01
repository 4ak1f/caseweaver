import { Maximize, Minus, Plus } from "lucide-react";
import { motion, useMotionValue } from "motion/react";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { basename, RANK, type Finding, type Process } from "./api";

const COLUMN = 210;
const ROW = 84;
const PAD = 60;

interface Node extends Process { x: number; y: number }

/** Parents on the left, children to the right, siblings stacked in the order they started. */
function layout(processes: Process[]) {
  const ids = new Set(processes.map((p) => p.id));
  const children = new Map<string, Process[]>();
  for (const p of processes) {
    const parent = ids.has(p.parent) && p.parent !== p.id ? p.parent : "";
    children.set(parent, [...(children.get(parent) ?? []), p]);
  }
  const nodes = new Map<string, Node>();
  let row = 0;
  let deepest = 0;
  const place = (p: Process, depth: number): number => {
    const node = { ...p, x: PAD + depth * COLUMN, y: 0 };
    nodes.set(p.id, node);
    deepest = Math.max(deepest, depth);
    const kids = (children.get(p.id) ?? []).filter((k) => !nodes.has(k.id)).map((k) => place(k, depth + 1));
    node.y = kids.length ? (kids[0] + kids[kids.length - 1]) / 2 : PAD + row++ * ROW;
    return node.y;
  };
  for (const root of children.get("") ?? []) place(root, 0);
  for (const p of processes) if (!nodes.has(p.id)) place(p, 0);
  return { nodes, width: PAD * 2 + deepest * COLUMN + 60, height: PAD * 2 + Math.max(row - 1, 0) * ROW };
}

/** The process tree, drawn as the attack happened. `now` is the replay position. */
export function Graph({ processes, findings, now, selected, select }: {
  processes: Process[]; findings: Finding[]; now: string; selected: string; select: (id: string) => void;
}) {
  const { nodes, width, height } = useMemo(() => layout(processes), [processes]);
  const frame = useRef<HTMLDivElement>(null);
  const x = useMotionValue(0);
  const y = useMotionValue(0);
  const [zoom, setZoom] = useState(1);
  // Start with the whole tree in view, but never so small that the names cannot be read.
  const [fit, setFit] = useState(1);
  useLayoutEffect(() => {
    const measure = () => setFit(Math.min(1, Math.max(0.5, frame.current!.clientWidth / width)));
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [width]);
  const dragged = useRef(false);
  const flags = new Map<string, Finding[]>();
  for (const f of findings) if (f.time <= now) flags.set(f.process, [...(flags.get(f.process) ?? []), f]);
  // A process shows once it has started, or once something it did has happened.
  const born = (n: Node) => !n.time || n.time <= now || flags.has(n.id);
  const reset = () => { x.set(0); y.set(0); setZoom(1); };
  const step = (by: number) => setZoom((z) => Math.min(2, Math.max(0.4, z * by)));

  return (
    <div className="graph" ref={frame} data-cursor="Drag to pan" style={{ height: Math.min(520, Math.max(300, height * fit + 40)) }}>
      <motion.svg width={width} height={height} drag dragMomentum={false} style={{ x, y }}
        animate={{ scale: fit * zoom }} initial={false} role="group" aria-label="Process tree"
        onDragStart={() => { dragged.current = true; }}
        onDragEnd={() => setTimeout(() => { dragged.current = false; }, 50)}>
        {[...nodes.values()].map((n) => {
          const parent = nodes.get(n.parent);
          if (!parent || parent === n || !born(n)) return null;
          const [x1, y1, x2, y2] = [parent.x, parent.y, n.x, n.y];
          const hot = flags.has(n.id);
          return (
            <motion.path key={`${n.id}-edge`} className={hot ? "edge hot" : "edge"}
              d={`M${x1} ${y1} C${x1 + COLUMN / 2} ${y1} ${x2 - COLUMN / 2} ${y2} ${x2} ${y2}`}
              initial={{ pathLength: 0 }} animate={{ pathLength: 1 }} transition={{ duration: 0.5, ease: "easeOut" }} />
          );
        })}
        {[...nodes.values()].filter(born).map((n) => {
          const mine = flags.get(n.id) ?? [];
          const worst = mine.reduce((a, f) => (RANK[f.level] > RANK[a] ? f.level : a), "low" as Finding["level"]);
          const name = basename(n.image);
          return (
            <motion.g key={n.id} className={["node", mine.length && worst, selected === n.id && "picked"].filter(Boolean).join(" ")}
              initial={{ opacity: 0, x: n.x - 24, y: n.y }} animate={{ opacity: 1, x: n.x, y: n.y }}
              transition={{ type: "spring", stiffness: 260, damping: 24 }}
              tabIndex={0} role="button" aria-pressed={selected === n.id}
              aria-label={`${name}, ${mine.length} findings`} data-cursor={name}
              onClick={() => { if (!dragged.current) select(selected === n.id ? "" : n.id); }}
              onKeyDown={(e) => { if (e.key === "Enter") select(selected === n.id ? "" : n.id); }}>
              {mine.length > 0 && (
                // One ring goes out each time this process does something new.
                <motion.circle key={mine.length} className="ripple" initial={{ r: 12, opacity: 0.8 }}
                  animate={{ r: 34, opacity: 0 }} transition={{ duration: 0.9 }} />
              )}
              <motion.circle className="dot" animate={{ r: mine.length ? 11 + Math.min(mine.length, 8) : 7 }} />
              {mine.length > 0 && <text className="tally" textAnchor="middle" dy="4">{mine.length}</text>}
              <text textAnchor="middle" y="-24">{name.length > 22 ? `${name.slice(0, 21)}…` : name}</text>
              <text className="when" textAnchor="middle" y="34">{n.time.slice(11, 19)}</text>
            </motion.g>
          );
        })}
      </motion.svg>
      <div className="zoom">
        <button className="icon" aria-label="Zoom in" onClick={() => step(1.25)}><Plus size={16} /></button>
        <button className="icon" aria-label="Zoom out" onClick={() => step(0.8)}><Minus size={16} /></button>
        <button className="icon" aria-label="Reset view" onClick={reset}><Maximize size={16} /></button>
      </div>
    </div>
  );
}

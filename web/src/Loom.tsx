import { animate, motion, useMotionValue, useMotionValueEvent, useTransform, type AnimationPlaybackControls } from "motion/react";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { Finding, Process } from "./api";
import { weave } from "./scale";

const words = (slug: string) => slug.replace(/-/g, " ");

/**
 * The attack as cloth: one thread for each process, a knot wherever a rule fired, and under it a punch card
 * of the ATT&CK stages on the same time axis. The shuttle is the replay position.
 */
export function Loom({ processes, findings, tactics, selected, open }: {
  processes: Process[]; findings: Finding[]; tactics: string[]; selected: number[]; open: (indexes: number[]) => void;
}) {
  const frame = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(1000);
  useLayoutEffect(() => {
    const measure = () => setWidth(Math.max(760, frame.current!.clientWidth));
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, []);
  const cloth = useMemo(() => weave(processes, findings, width), [processes, findings, width]);
  const card = cloth.height + 26;
  const total = card + tactics.length * 22 + 8;

  // The right edge of what is on screen, so the stage names stay readable when the cloth is wider than it.
  const [edge, setEdge] = useState(Infinity);
  const look = () => setEdge(frame.current!.scrollLeft + frame.current!.clientWidth);
  useLayoutEffect(look, [width]);

  const shuttle = useMotionValue(0);
  const [reached, setReached] = useState(0);
  const [hover, setHover] = useState<number | null>(null);
  const [playing, setPlaying] = useState(false);
  const run = useRef<AnimationPlaybackControls | null>(null);
  const label = useTransform(shuttle, (v) => cloth.timeAt(v));
  useMotionValueEvent(shuttle, "change", (v) => {
    setReached(Math.round(v));
    // While it plays, the view follows the shuttle.
    if (run.current && playing) frame.current!.scrollLeft = v - frame.current!.clientWidth * 0.7;
  });

  const stop = () => { run.current?.stop(); setPlaying(false); };
  const weaveFrom = (from: number, time: number) => {
    run.current?.stop();
    shuttle.set(from);
    run.current = animate(shuttle, width, { duration: time, ease: "linear", onComplete: () => setPlaying(false) });
  };
  // A new case weaves itself in once; after that the position is the reader's.
  useEffect(() => { weaveFrom(0, 1.4); return () => run.current?.stop(); }, [width]); // eslint-disable-line
  const replay = () => {
    if (playing) { stop(); return; }
    setPlaying(true);
    const from = shuttle.get() >= width - 1 ? 0 : shuttle.get();
    weaveFrom(from, ((width - from) / width) * 12);
  };
  useEffect(() => {
    const press = (e: KeyboardEvent) => {
      if (e.key !== " " || (e.target as HTMLElement).closest("input, textarea, button, [role=button], a, dialog")) return;
      e.preventDefault();
      replay();
    };
    window.addEventListener("keydown", press);
    return () => window.removeEventListener("keydown", press);
  });

  const pointer = (e: React.PointerEvent) => Math.min(width, Math.max(0, e.clientX - e.currentTarget.getBoundingClientRect().left));
  const clip = useTransform(shuttle, (v) => v + 2);

  return (
    <section className="loom" aria-label="How the attack unfolded">
      <div className="controls">
        <button className="go" onClick={replay}>{playing ? "Pause" : "Replay the attack"}</button>
        <input type="range" min={0} max={width} value={reached} aria-label="Replay position"
          onChange={(e) => { stop(); shuttle.set(Number(e.target.value)); }} />
        <motion.output>{label}</motion.output>
        <p className="keys">Click a knot for its evidence. Drag across the threads to move through time. Space replays, J and K change case.</p>
      </div>
      <div className="frame" ref={frame} onScroll={look}>
        <svg width={width} height={total} role="group" aria-label="Process threads"
          onPointerMove={(e) => { const p = pointer(e); setHover(p); if (e.buttons === 1) { stop(); shuttle.set(p); } }}
          onPointerDown={(e) => { stop(); shuttle.set(pointer(e)); }}
          onPointerLeave={() => setHover(null)}>
          <defs>
            <clipPath id="woven"><motion.rect x="-10" y="-20" height={total + 40} width={clip} /></clipPath>
            <pattern id="warp" width="9" height={total} patternUnits="userSpaceOnUse"><line x1="1" y1="0" x2="1" y2={total} /></pattern>
          </defs>
          <rect className="warp" width={width} height={cloth.height} fill="url(#warp)" />
          {/* The whole pattern, faintly, so the reader can see how far there is to go. */}
          {[false, true].map((done) => (
            <g key={String(done)} className={done ? "woven" : "ahead"} clipPath={done ? "url(#woven)" : undefined}>
              {cloth.threads.map((t) => (
                <g key={t.id} className={findings.some((f) => f.process === t.id) ? "thread hot" : "thread"}>
                  {t.parent !== null && (
                    <path d={`M${t.from - 26} ${t.parent} C${t.from - 6} ${t.parent} ${t.from - 22} ${t.y} ${t.from} ${t.y}`} />
                  )}
                  <path d={`M${t.from} ${t.y} H${t.to}`} />
                </g>
              ))}
            </g>
          ))}
          {cloth.threads.map((t) => (
            <motion.text key={t.id} className="name" x={t.from + 2} y={t.y - 17}
              animate={{ opacity: t.from <= reached + 1 ? 1 : 0.28 }}>
              {t.name.length > 26 ? `${t.name.slice(0, 25)}…` : t.name}
            </motion.text>
          ))}
          {cloth.knots.map((k) => {
            const on = k.x <= reached + 1;
            const picked = k.findings.some((i) => selected.includes(i));
            const size = k.findings.length > 1 ? 20 : 14;
            const name = cloth.threads.find((t) => t.id === k.thread)!.name;
            return (
              <motion.g key={k.key} className={`knot ${k.level}${picked ? " picked" : ""}`} style={{ x: k.x, y: k.y }}
                initial={false} animate={{ scale: on ? 1 : 0.45, opacity: on ? 1 : 0.35, rotate: on ? 45 : -45 }}
                transition={{ type: "spring", stiffness: 420, damping: 18 }} whileHover={{ scale: 1.35 }}
                role="button" tabIndex={0} aria-label={`${name}: ${k.findings.length} finding${k.findings.length === 1 ? "" : "s"}, ${findings[k.findings[0]].title}`}
                onPointerDown={(e: React.PointerEvent) => e.stopPropagation()}
                onClick={() => open(k.findings)}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(k.findings); } }}>
                <rect className="hit" x={-15} y={-15} width={30} height={30} />
                <rect x={-size / 2} y={-size / 2} width={size} height={size} />
                {k.findings.length > 1 && <text transform="rotate(-45)" dy="3.5">{k.findings.length}</text>}
              </motion.g>
            );
          })}
          <g className="card">
            {tactics.map((tactic, row) => (
              <g key={tactic} transform={`translate(0 ${card + row * 22})`}>
                <line x1="0" x2={width} y1="0" y2="0" />
                {cloth.knots.filter((k) => k.findings.some((i) => findings[i].tactics.includes(tactic))).map((k) => (
                  <motion.rect key={k.key} x={k.x - 5} y={-7} width="10" height="14" rx="2" initial={false}
                    animate={{ opacity: k.x <= reached + 1 ? 1 : 0.18 }} />
                ))}
                <text x={Math.min(width, edge) - 8} y="4">{words(tactic)}</text>
              </g>
            ))}
          </g>
          <motion.g className="shuttle" style={{ x: shuttle }}><line y1="0" y2={total} /><path d="M-7 0 H7 L0 10 Z" /></motion.g>
          {hover !== null && (
            <g className="reading" transform={`translate(${hover} 0)`}>
              <line y1="0" y2={total} />
              <text x={hover > width - 90 ? -8 : 8} y="11" textAnchor={hover > width - 90 ? "end" : "start"}>{cloth.timeAt(hover)}</text>
            </g>
          )}
        </svg>
      </div>
    </section>
  );
}

import { motion, useMotionValue, useSpring, useTransform } from "motion/react";

const STRANDS = Array.from({ length: 9 }, (_, i) => i);

/** Separate events on the left, woven into one thread on the right. The threads lean towards the pointer. */
export function Weave() {
  const mouse = useMotionValue(0.5);
  const y = useSpring(mouse, { stiffness: 90, damping: 16 });
  const knot = useTransform(y, (v) => 90 + v * 220);
  return (
    <svg className="weave" viewBox="0 0 460 400" aria-hidden="true"
      onPointerMove={(e) => { const r = e.currentTarget.getBoundingClientRect(); mouse.set((e.clientY - r.top) / r.height); }}
      onPointerLeave={() => mouse.set(0.5)}>
      {STRANDS.map((i) => <Strand key={i} index={i} knot={knot} />)}
      <motion.circle cx={330} cy={knot} r={14} className="knot" />
      <motion.path d={useTransform(knot, (k) => `M330 ${k} C380 ${k} 390 200 450 200`)} className="thread" />
    </svg>
  );
}

function Strand({ index, knot }: { index: number; knot: ReturnType<typeof useTransform<number, number>> }) {
  const from = 30 + index * 42;
  const d = useTransform(knot, (k) => `M20 ${from} C170 ${from} 190 ${k} 330 ${k}`);
  const delay = index * 0.08;
  return (
    <g>
      <motion.path d={d} className="strand" initial={{ pathLength: 0 }} animate={{ pathLength: 1 }} transition={{ delay, duration: 1 }} />
      <motion.circle cx={20} cy={from} r={5} className="seed" initial={{ scale: 0 }} animate={{ scale: 1 }} transition={{ delay }} />
    </g>
  );
}

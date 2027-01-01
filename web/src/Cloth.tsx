import { motion, useMotionValue, useSpring, useTransform, type MotionValue } from "motion/react";

const WEFT = Array.from({ length: 11 }, (_, i) => i);

function Weft({ row, x, y }: { row: number; x: MotionValue<number>; y: MotionValue<number> }) {
  const base = 20 + row * 24;
  // The nearer the pointer is to a thread, the further it is plucked towards it.
  const d = useTransform([x, y], ([px, py]: number[]) => {
    const pull = Math.max(0, 1 - Math.abs(py - base) / 90) * (py - base);
    return `M0 ${base} Q${px} ${base + pull * 1.6} 1200 ${base}`;
  });
  return (
    <motion.path d={d} className={row === 5 ? "weft red" : "weft"} initial={{ pathLength: 0 }} animate={{ pathLength: 1 }}
      transition={{ delay: 0.15 + row * 0.07, duration: 0.9, ease: "easeInOut" }} />
  );
}

/** A length of loose cloth to run the pointer across. */
export function Cloth() {
  const mx = useMotionValue(600);
  const my = useMotionValue(-200);
  const spring = { stiffness: 260, damping: 11 };
  const x = useSpring(mx, spring);
  const y = useSpring(my, spring);
  return (
    <svg className="cloth" viewBox="0 0 1200 280" preserveAspectRatio="none" aria-hidden="true"
      onPointerMove={(e) => {
        const box = e.currentTarget.getBoundingClientRect();
        mx.set(((e.clientX - box.left) / box.width) * 1200);
        my.set(((e.clientY - box.top) / box.height) * 280);
      }}
      onPointerLeave={() => my.set(-200)}>
      {Array.from({ length: 80 }, (_, i) => <line key={i} x1={i * 15 + 6} x2={i * 15 + 6} y1="0" y2="280" />)}
      {WEFT.map((row) => <Weft key={row} row={row} x={x} y={y} />)}
    </svg>
  );
}

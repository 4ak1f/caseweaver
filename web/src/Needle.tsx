import { useEffect, useRef } from "react";

const LINKS = 14;
const LENGTH = 5;
const CLICKABLE = "button, a, summary, [role=button], [role=radio], [role=tab]";
const NATIVE = "input, textarea, select, pre, code, dd";

/**
 * The pointer as a needle pulling a short thread. The tip is the exact click point; the thread hangs from the
 * eye and settles under its own weight. Text and sliders keep the system pointer, and so do touch screens and
 * anyone who has asked for less motion.
 */
export function Needle() {
  const layer = useRef<SVGSVGElement>(null);
  const needle = useRef<SVGGElement>(null);
  const thread = useRef<SVGPathElement>(null);

  useEffect(() => {
    if (!matchMedia("(pointer: fine)").matches || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const svg = layer.current!;
    const chain = Array.from({ length: LINKS }, () => ({ x: 0, y: 0, px: 0, py: 0 }));
    let x = 0, y = 0, frame = 0, still = 0, seen = false;

    const draw = () => {
      // The eye sits 24px down the needle, which leans at 35 degrees.
      const head = chain[0];
      head.x = x + 13.8; head.y = y + 19.7;
      let moved = 0;
      for (let i = 1; i < LINKS; i++) {
        const p = chain[i];
        const vx = (p.x - p.px) * 0.86, vy = (p.y - p.py) * 0.86;
        p.px = p.x; p.py = p.y;
        p.x += vx; p.y += vy + 0.7;
        const q = chain[i - 1];
        const dx = p.x - q.x, dy = p.y - q.y, far = Math.hypot(dx, dy) || 1;
        p.x = q.x + (dx / far) * LENGTH; p.y = q.y + (dy / far) * LENGTH;
        moved += Math.abs(p.x - p.px) + Math.abs(p.y - p.py);
      }
      thread.current!.setAttribute("d", chain.map((p, i) => `${i ? "L" : "M"}${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(""));
      still = moved < 0.15 ? still + 1 : 0;
      frame = still > 20 ? 0 : requestAnimationFrame(draw);
    };
    const move = (e: PointerEvent) => {
      if (e.pointerType === "touch") return;
      x = e.clientX; y = e.clientY; still = 0;
      const target = e.target as Element;
      const system = !!target.closest(NATIVE);
      document.documentElement.classList.add("needled");
      svg.classList.toggle("away", system);
      svg.classList.toggle("ready", !system && !!target.closest(CLICKABLE));
      needle.current!.style.transform = `translate(${x}px, ${y}px)`;
      if (!seen) { chain.forEach((p, i) => { p.x = p.px = x + 13.8; p.y = p.py = y + 19.7 + i * LENGTH; }); seen = true; }
      if (!frame) frame = requestAnimationFrame(draw);
    };
    const press = () => svg.classList.add("down");
    const release = () => svg.classList.remove("down");
    const leave = () => svg.classList.add("away");
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerdown", press);
    window.addEventListener("pointerup", release);
    document.documentElement.addEventListener("pointerleave", leave);
    return () => {
      cancelAnimationFrame(frame);
      document.documentElement.classList.remove("needled");
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerdown", press);
      window.removeEventListener("pointerup", release);
      document.documentElement.removeEventListener("pointerleave", leave);
    };
  }, []);

  return (
    <svg ref={layer} className="needle away" aria-hidden="true">
      <path ref={thread} className="tail" />
      <g ref={needle}>
        <g transform="rotate(-35)">
          <g className="steel">
            <path d="M0 0 L2.6 9 L3 27 Q0 31 -3 27 L-2.6 9 Z" />
            <ellipse cx="0" cy="24" rx="1" ry="2.6" />
          </g>
        </g>
      </g>
    </svg>
  );
}

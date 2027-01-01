import { AnimatePresence, motion } from "motion/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { basename, call, STATUS, type Case, type Finding, type Status } from "./api";
import { Loom } from "./Loom";

const TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
  "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement",
  "collection", "command-and-control", "exfiltration", "impact"];
const KEYS: Record<string, Status> = { t: "true_positive", i: "investigating", f: "false_positive" };
const VERDICTS: Status[] = ["new", "investigating", "true_positive", "false_positive"];
const DETAIL = ["CommandLine", "TargetObject", "TargetImage", "ImageLoaded", "TargetFilename", "ScriptBlockText",
  "Payload", "DestinationIp", "QueryName", "ServiceFileName", "ObjectName"];
const detail = (f: Finding) => DETAIL.map((k) => f.data[k]).find(Boolean) ?? "";

type Run = (action: () => Promise<unknown>) => Promise<void>;

export function CaseView({ case: c, run }: { case: Case; run: Run }) {
  const [selected, setSelected] = useState<number[]>([]);
  const [note, setNote] = useState("");

  // Some logs, such as PowerShell script blocks, name no process. Give those a thread of their own.
  const tree = useMemo(() => {
    const known = new Set(c.processes.map((p) => p.id));
    const findings = c.findings.map((f) => (known.has(f.process) ? f : { ...f, process: "unrecorded" }));
    const extra = { id: "unrecorded", image: "no process recorded", command: "", user: "", time: "", parent: "" };
    const loose = findings.some((f) => f.process === "unrecorded");
    return { findings, processes: loose ? [...c.processes, extra] : c.processes };
  }, [c]);
  const tactics = useMemo(() => TACTICS.filter((t) => c.tactics.includes(t)), [c]);

  const decide = (status: Status) =>
    void run(async () => { await call(`/api/cases/${c.id}/decision`, "POST", { status, note }); setNote(""); });

  useEffect(() => {
    const press = (e: KeyboardEvent) => {
      if (e.key === "Escape") { setSelected([]); return; }
      if (e.ctrlKey || e.metaKey || e.altKey || e.repeat || (e.target as HTMLElement).closest("input, textarea")) return;
      if (KEYS[e.key]) decide(KEYS[e.key]);
    };
    window.addEventListener("keydown", press);
    return () => window.removeEventListener("keydown", press);
  });

  return (
    <article>
      <header className="head">
        <h2>{c.title}</h2>
        <dl>
          <div><dt>Machine</dt><dd>{c.host}</dd></div>
          <div><dt>Time (UTC)</dt><dd>{c.start.slice(0, 10)} {c.start.slice(11, 19)} to {c.end.slice(11, 19)}</dd></div>
          <div><dt>Severity</dt><dd className={`sev ${c.severity}`}>{c.severity}</dd></div>
          <div><dt>Evidence</dt><dd>{c.source}</dd></div>
        </dl>
      </header>

      <Loom processes={tree.processes} findings={tree.findings} tactics={tactics} selected={selected} open={setSelected} />

      <section className="verdict" aria-label="Your verdict">
        <h3>Your call</h3>
        <div className="switch" role="radiogroup" aria-label="Verdict">
          {VERDICTS.map((status) => (
            <button key={status} role="radio" aria-checked={c.status === status} className={status} onClick={() => decide(status)}>
              {c.status === status && <motion.i layoutId="verdict" transition={{ type: "spring", stiffness: 500, damping: 36 }} />}
              <span>{STATUS[status]}</span>
              {status !== "new" && <kbd>{Object.keys(KEYS).find((k) => KEYS[k] === status)!.toUpperCase()}</kbd>}
            </button>
          ))}
        </div>
        <input value={note} maxLength={2000} placeholder="Why? Add a note, then choose or press Enter" aria-label="Note" onChange={(e) => setNote(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter" && note.trim()) decide(c.status); }} />
        <a href={`/api/cases/${c.id}/report.md`} download>Download the report</a>
        {c.history.length > 0 && (
          <ol className="history">
            {c.history.map((h, i) => <li key={i}><time>{h.at}</time> <b>{STATUS[h.status]}</b> {h.note}</li>)}
          </ol>
        )}
      </section>

      <section className="tape">
        <h3>Every finding, in order</h3>
        {c.total_findings > c.findings.length && (
          <p className="soft">This case has {c.total_findings} findings; {c.findings.length} are listed (the most severe, minus muted ones).</p>
        )}
        <ol>
          {tree.findings.map((f, i) => (
            <li key={`${f.rule}-${f.record}-${i}`} className={f.level}>
              <button onClick={() => setSelected([i])} aria-current={selected.includes(i)}>
                <time>{f.time.slice(11, 19)}</time>
                <b>{f.title}</b>
                <code>{detail(f)}</code>
              </button>
            </li>
          ))}
        </ol>
      </section>

      <AnimatePresence>
        {selected.length > 0 && selected.every((i) => tree.findings[i]) && (
          <Pull key="pull" findings={selected.map((i) => tree.findings[i])} processes={tree.processes} run={run} close={() => setSelected([])} />
        )}
      </AnimatePresence>
    </article>
  );
}

/** The sheet pulled out from under the loom: what one knot is made of. */
function Pull({ findings, processes, run, close }: { findings: Finding[]; processes: Case["processes"]; run: Run; close: () => void }) {
  const [at, setAt] = useState(0);
  const f = findings[Math.min(at, findings.length - 1)];
  const process = processes.find((p) => p.id === f.process && p.id !== "unrecorded");
  // Keyboard users land on the sheet when it opens and return to where they were when it closes.
  const shut = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    shut.current?.focus({ preventScroll: true });
    return () => before?.focus({ preventScroll: true });
  }, []);
  const mute = (image: string) =>
    void run(async () => { await call("/api/mutes", "POST", { rule: f.rule, image, title: f.title }); close(); });
  return (
    <motion.aside className={`pull ${f.level}`} aria-label="Finding" initial={{ y: "100%" }} animate={{ y: 0 }} exit={{ y: "100%" }}
      transition={{ type: "spring", stiffness: 320, damping: 34 }}>
      <div className="in">
        <div className="top">
          <h4>{f.title}</h4>
          <button ref={shut} className="close" onClick={close}>Close</button>
        </div>
        {findings.length > 1 && (
          <div className="many" role="tablist" aria-label="Findings in this knot">
            {findings.map((one, i) => (
              <button key={i} role="tab" aria-selected={i === at} onClick={() => setAt(i)} className={one.level}>{i + 1}</button>
            ))}
          </div>
        )}
        <div className="cols">
          <div>
            <p>{f.description}</p>
            {process && <p><b>{basename(process.image)}</b>{process.user && <> run by {process.user}</>}</p>}
            {process?.command && <pre>{process.command}</pre>}
            <p className="soft">
              {[f.techniques.join(", "), `${f.level} severity`, `record ${f.record}`, `event ${f.event_id}`].filter(Boolean).join(", ")}.
              Rule by {f.author || "unknown"}.
            </p>
            <div className="mute">
              {process && <button onClick={() => mute(process.image)}>Mute this rule for {basename(process.image)}</button>}
              <button onClick={() => mute("")}>Mute this rule everywhere</button>
            </div>
          </div>
          <dl>
            {Object.entries(f.data).map(([k, v]) => (<div key={k}><dt>{k}</dt><dd>{v}</dd></div>))}
          </dl>
        </div>
      </div>
    </motion.aside>
  );
}

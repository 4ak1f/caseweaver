import { Download, Pause, Play } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useEffect, useMemo, useState } from "react";
import { basename, call, STATUS, type Case, type Finding, type Status } from "./api";
import { Graph } from "./Graph";

const TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
  "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement",
  "collection", "command-and-control", "exfiltration", "impact"];
const KEYS: Record<string, Status> = { t: "true_positive", i: "investigating", f: "false_positive" };
const words = (slug: string) => slug.replace(/-/g, " ");
const DETAIL = ["CommandLine", "TargetObject", "TargetImage", "ImageLoaded", "TargetFilename", "ScriptBlockText",
  "Payload",
  "DestinationIp", "QueryName", "ServiceFileName", "ObjectName"];
const detail = (f: Finding) => DETAIL.map((k) => f.data[k]).find(Boolean) ?? "";

export function CaseView({ case: c, run }: { case: Case; run: (action: () => Promise<unknown>) => Promise<void> }) {
  const [at, setAt] = useState(c.findings.length - 1);
  const [playing, setPlaying] = useState(false);
  const [process, setProcess] = useState("");
  const [open, setOpen] = useState(-1);
  const [note, setNote] = useState("");
  const last = c.findings.length - 1;
  const position = Math.min(at, last);
  const now = position === last ? "9999" : c.findings[position].time;

  // Some logs, such as PowerShell script blocks, name no process. Show those on a node of their own.
  const tree = useMemo(() => {
    const known = new Set(c.processes.map((p) => p.id));
    const findings = c.findings.map((f) => (known.has(f.process) ? f : { ...f, process: "unrecorded" }));
    const loose = findings.some((f) => f.process === "unrecorded");
    const extra = { id: "unrecorded", image: "no process recorded", command: "", user: "", time: "", parent: "" };
    return { findings, processes: loose ? [...c.processes, extra] : c.processes };
  }, [c]);

  useEffect(() => {
    if (!playing) return;
    if (position >= last) { setPlaying(false); return; }
    const timer = setTimeout(() => setAt(position + 1), 700);
    return () => clearTimeout(timer);
  }, [playing, position, last]);

  const toggle = () => { if (!playing && position >= last) setAt(0); setPlaying(!playing); };
  const decide = (status: Status) =>
    void run(async () => { await call(`/api/cases/${c.id}/decision`, "POST", { status, note }); setNote(""); });

  useEffect(() => {
    const press = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement;
      if (e.ctrlKey || e.metaKey || e.altKey || e.repeat || target.closest("input, textarea")) return;
      if (KEYS[e.key]) decide(KEYS[e.key]);
      else if (e.key === " " && !target.closest("button, [role=button], a")) { e.preventDefault(); toggle(); }
    };
    window.addEventListener("keydown", press);
    return () => window.removeEventListener("keydown", press);
  });

  const happened = c.findings.slice(0, position + 1);
  const reached = new Set(happened.flatMap((f) => f.tactics));
  const picked = tree.processes.find((p) => p.id === process);
  const shown = tree.findings.map((f, i) => ({ f, i })).filter(({ f, i }) => i <= position && (!process || f.process === process));
  const mute = (f: Finding, image: string) =>
    void run(() => call("/api/mutes", "POST", { rule: f.rule, image, title: f.title }));

  return (
    <article>
      <header>
        <p className="where">{c.host}, {c.start.slice(0, 19)} to {c.end.slice(11, 19)} UTC, from {c.source}</p>
        <h2>{c.title}</h2>
        <div className="verdicts">
          <AnimatePresence mode="wait">
            <motion.span key={c.status} className={`stamp ${c.status}`}
              initial={{ scale: 2.2, opacity: 0, rotate: -16 }} animate={{ scale: 1, opacity: 1, rotate: -4 }}
              exit={{ opacity: 0 }} transition={{ type: "spring", stiffness: 600, damping: 24 }}>
              {STATUS[c.status]}
            </motion.span>
          </AnimatePresence>
          <input value={note} maxLength={2000} placeholder="Note for the record (optional)" aria-label="Note"
            onChange={(e) => setNote(e.target.value)} />
          <button data-cursor="Press T" onClick={() => decide("true_positive")}>True positive</button>
          <button data-cursor="Press I" onClick={() => decide("investigating")}>Investigating</button>
          <button data-cursor="Press F" onClick={() => decide("false_positive")}>False positive</button>
          <a className="button" href={`/api/cases/${c.id}/report.md`} download>
            <Download size={16} aria-hidden="true" />Report
          </a>
        </div>
      </header>

      <ol className="killchain" aria-label="Attack stages reached">
        {TACTICS.map((t) => (
          <li key={t} className={reached.has(t) ? "on" : c.tactics.includes(t) ? "later" : ""}
            title={words(t)} data-cursor={words(t)}>
            <motion.i animate={{ scaleX: reached.has(t) ? 1 : 0 }} transition={{ type: "spring", stiffness: 200, damping: 26 }} />
            <span>{words(t)}</span>
          </li>
        ))}
      </ol>

      <Graph processes={tree.processes} findings={tree.findings} now={now} selected={process} select={setProcess} />

      <div className="replay">
        <button className="primary" onClick={toggle} aria-label={playing ? "Pause replay" : "Replay the attack"} data-cursor="Space">
          {playing ? <Pause size={16} /> : <Play size={16} />}
        </button>
        <input type="range" min={0} max={last} value={position} aria-label="Replay position"
          onChange={(e) => { setPlaying(false); setAt(Number(e.target.value)); }} />
        <span className="mono">{c.findings[position].time.slice(11, 19)}</span>
        <span>{position + 1} of {c.findings.length}</span>
      </div>

      <AnimatePresence>
        {picked && (
          <motion.div className="picked-process" initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}>
            <p><b>{basename(picked.image)}</b> {picked.user && <>run by {picked.user}</>}{" "}
              <button className="quiet" onClick={() => setProcess("")}>Show all processes</button></p>
            <pre>{picked.command || picked.image}</pre>
          </motion.div>
        )}
      </AnimatePresence>

      <h3>Timeline</h3>
      {c.total_findings > c.findings.length && (
        <p className="soft">{c.total_findings} findings in this case; the {c.findings.length} most severe are shown or muted.</p>
      )}
      <ol className="timeline">
        {shown.map(({ f, i }) => (
          <motion.li key={`${f.rule}-${f.record}-${i}`} layout="position" className={`${f.level}${open === i ? " open" : ""}`}
            initial={{ opacity: 0, x: -20 }} animate={{ opacity: 1, x: 0 }}>
            <button className="row" aria-expanded={open === i} onClick={() => setOpen(open === i ? -1 : i)}>
              <span className="mono time">{f.time.slice(11, 19)}</span>
              <span className="what">{f.title}<small className="mono">{detail(f)}</small></span>
              <span className="level">{f.level}</span>
            </button>
            <AnimatePresence initial={false}>
              {open === i && (
                <motion.div className="more" initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }}
                  exit={{ height: 0, opacity: 0 }}>
                  <p>{f.description}</p>
                  <p className="soft">
                    {f.techniques.join(", ")} {f.techniques.length > 0 && "· "}record {f.record}, event {f.event_id}. Rule by {f.author || "unknown"}.
                  </p>
                  <dl>
                    {Object.entries(f.data).map(([k, v]) => (<div key={k}><dt>{k}</dt><dd className="mono">{v}</dd></div>))}
                  </dl>
                  <div className="mute">
                    {c.processes.some((p) => p.id === f.process) && (
                      <button onClick={() => mute(f, c.processes.find((p) => p.id === f.process)!.image)}>
                        Mute this rule for {basename(c.processes.find((p) => p.id === f.process)!.image)}
                      </button>
                    )}
                    <button onClick={() => mute(f, "")}>Mute this rule everywhere</button>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </motion.li>
        ))}
      </ol>

      {c.history.length > 0 && (
        <>
          <h3>Decisions</h3>
          <ul className="history">
            {c.history.map((h, i) => <li key={i}><span className="mono">{h.at}</span><b>{STATUS[h.status]}</b><span>{h.note}</span></li>)}
          </ul>
        </>
      )}
    </article>
  );
}

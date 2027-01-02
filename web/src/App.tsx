import { AnimatePresence, motion } from "motion/react";
import { useCallback, useEffect, useRef, useState } from "react";
import { call, HOSTED, STATUS, type Case, type Mute, type Summary } from "./api";
import { CaseView } from "./CaseView";
import { Cloth } from "./Cloth";
import { Samples } from "./Samples";

export function App() {
  const [cases, setCases] = useState<Summary[] | null>(null);
  const [selected, setSelected] = useState("");
  const [current, setCurrent] = useState<Case | null>(null);
  const [mutes, setMutes] = useState<Mute[]>([]);
  const [busy, setBusy] = useState("");
  const [problem, setProblem] = useState("");
  const [dragging, setDragging] = useState(false);
  const [theme, setTheme] = useState(() => {
    try { const saved = localStorage.getItem("caseweaver-theme"); if (saved === "light" || saved === "dark") return saved; } catch { /* not kept */ }
    return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  });
  const picker = useRef<HTMLInputElement>(null);
  const [version, setVersion] = useState(0);

  const refresh = useCallback(async () => {
    setCases(await call<Summary[]>("/api/cases"));
    setMutes(await call<Mute[]>("/api/mutes"));
    setVersion((v) => v + 1);
  }, []);
  const run = useCallback(async (action: () => Promise<unknown>) => {
    try {
      setProblem("");
      await action();
      await refresh();
    } catch (error) {
      setProblem((error as Error).message);
    }
  }, [refresh]);
  useEffect(() => void refresh().catch((e: Error) => setProblem(e.message)), [refresh]);

  const key = cases?.some((c) => c.id === selected) ? selected : (cases?.[0]?.id ?? "");
  useEffect(() => {
    if (!key) { setCurrent(null); return; }
    let stale = false;
    call<Case>(`/api/cases/${key}`).then((c) => { if (!stale) setCurrent(c); }, (e: Error) => setProblem(e.message));
    return () => { stale = true; };
  }, [key, version]);
  // Keep the case on screen when muting changes where it sorts.
  useEffect(() => { if (key && key !== selected) setSelected(key); }, [key, selected]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("caseweaver-theme", theme); } catch { /* not kept */ }
  }, [theme]);

  async function upload(files: File[]) {
    if (HOSTED) { setProblem("This online copy only opens its own sample logs. Install CaseWeaver to open your own logs."); return; }
    setProblem("");
    const failed: string[] = [];
    for (const file of files) {
      setBusy(`Reading ${file.name}. A large log can take a minute.`);
      const body = new FormData();
      body.append("file", file);
      await call<{ cases: number; events: number; damaged: boolean }>("/api/imports", "POST", body).then(
        (r) => {
          if (r.damaged) failed.push(`${file.name}: part of the file is damaged, so only ${r.events} events were read.`);
          if (!r.cases) failed.push(`${file.name}: nothing matched a rule.`);
        },
        (e: Error) => failed.push(e.message),
      );
    }
    setBusy("");
    await refresh().catch(() => {});
    setProblem(failed.join(" "));
  }

  useEffect(() => {
    const press = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey || (e.target as HTMLElement).closest("input, textarea")) return;
      if ((e.key === "j" || e.key === "k") && cases?.length) {
        const i = cases.findIndex((c) => c.id === key) + (e.key === "j" ? 1 : -1);
        setSelected(cases[Math.min(cases.length - 1, Math.max(0, i))].id);
      }
    };
    window.addEventListener("keydown", press);
    return () => window.removeEventListener("keydown", press);
  });

  const empty = cases !== null && !cases.length;
  const add = () => picker.current?.click();
  return (
    <div className="app"
      onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
      onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node)) setDragging(false); }}
      onDrop={(e) => { e.preventDefault(); setDragging(false); void upload([...e.dataTransfer.files]); }}>
      <header className="bar">
        <h1>Case<span>Weaver</span></h1>
        {mutes.length > 0 && (
          <details className="mutes">
            <summary>{mutes.length} muted rule{mutes.length === 1 ? "" : "s"}</summary>
            <ul>
              {mutes.map((m) => (
                <li key={m.id}>
                  <span>{m.title}, {m.image || "everywhere"}</span>
                  <button aria-label={`Unmute ${m.title}`} onClick={() => void run(() => call(`/api/mutes/${m.id}`, "DELETE"))}>Unmute</button>
                </li>
              ))}
            </ul>
          </details>
        )}
        {!empty && (
          <details className="library">
            <summary>Sample logs</summary>
            <Samples run={run} />
          </details>
        )}
        <button className="text" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? "Light" : "Dark"} theme</button>
        {!empty && !HOSTED && (
          <button className="text" onClick={() => { if (confirm("Remove every case and its decisions?")) void run(() => call("/api/imports", "DELETE")); }}>
            Clear all
          </button>
        )}
        {!HOSTED && <button className="go" onClick={add}>Add event log</button>}
      </header>
      {HOSTED && <p className="notice"><span>Online sample. Your decisions and mutes are kept for a short while and may reset. To open your own logs, <a href="https://github.com/4ak1f/caseweaver">install CaseWeaver</a>.</span></p>}
      <input ref={picker} type="file" multiple hidden accept=".evtx,.xml,.json,.jsonl,.gz,.zip"
        onChange={(e) => { void upload([...(e.target.files ?? [])]); e.target.value = ""; }} />

      {!empty && cases && (
        <nav aria-label="Cases">
        <ul className="spools">
          {cases.map((c) => (
            <li key={c.id}>
              <button title={c.title} ref={c.id === key ? (node) => node?.scrollIntoView({ block: "nearest", inline: "nearest" }) : undefined}
                className={`${c.severity} ${c.status}`} aria-current={c.id === key} onClick={() => setSelected(c.id)}>
                <span>{c.title}</span>
                <small>{c.host}, {c.findings} finding{c.findings === 1 ? "" : "s"}{c.status !== "new" && `, ${STATUS[c.status].toLowerCase()}`}</small>
                {c.id === key && <motion.i layoutId="spool" transition={{ type: "spring", stiffness: 420, damping: 34 }} />}
              </button>
            </li>
          ))}
        </ul>
        </nav>
      )}

      <AnimatePresence>
        {dragging && (
          <motion.div className="drop" aria-hidden="true" initial={{ clipPath: "inset(0 100% 0 0)" }} animate={{ clipPath: "inset(0 0% 0 0)" }} exit={{ opacity: 0 }}>
            <p>Let go to weave it</p>
          </motion.div>
        )}
      </AnimatePresence>
      <main>
        {busy && <p className="notice" role="status">{busy}</p>}
        {problem && (
          <div className="notice error" role="alert">
            <span>{problem}</span>
            <button onClick={() => setProblem("")}>Dismiss</button>
          </div>
        )}
        {empty ? (
          <section className="empty">
            <h2>Find the thread through an attack</h2>
            <Cloth />
            <div className="below">
              <p>{HOSTED ? "CaseWeaver" : "Drop a Windows event log on this page. CaseWeaver"} checks it against 2,900 community detection rules and weaves the hits into one thread for each process, which you can replay.</p>
              <div>
                <button className="go" onClick={() => void run(() => call("/api/demo", "POST"))}>Load a sample intrusion</button>
                {!HOSTED && <button onClick={add}>Open your own log</button>}
                {!HOSTED && <small>EVTX, event XML or JSON lines. Nothing leaves this computer.</small>}
              </div>
            </div>
            <h3>Or weave a recorded attack</h3>
            <Samples run={run} />
          </section>
        ) : (
          current && <CaseView key={current.id} case={current} run={run} />
        )}
      </main>
    </div>
  );
}

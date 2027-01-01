import { Search, Upload, X } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useCallback, useEffect, useRef, useState } from "react";
import { call, RANK, STATUS, type Case, type Mute, type Summary } from "./api";
import { CaseView } from "./CaseView";
import { ThemeSwitch } from "./theme";
import { Weave } from "./Weave";

export function App() {
  const [cases, setCases] = useState<Summary[] | null>(null);
  const [selected, setSelected] = useState("");
  const [current, setCurrent] = useState<Case | null>(null);
  const [mutes, setMutes] = useState<Mute[]>([]);
  const [busy, setBusy] = useState("");
  const [problem, setProblem] = useState("");
  const [dragging, setDragging] = useState(false);
  const [find, setFind] = useState("");
  const picker = useRef<HTMLInputElement>(null);
  const search = useRef<HTMLInputElement>(null);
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

  // The room warms with the severity of the case in hand, and cools once it is closed.
  const closed = current?.status === "false_positive" || current?.status === "true_positive";
  useEffect(() => {
    document.documentElement.style.setProperty("--heat", String(!current ? 0.4 : closed ? 0.1 : RANK[current.severity] / 4));
  }, [current, closed]);

  async function upload(files: File[]) {
    setProblem("");
    const failed: string[] = [];
    for (const file of files) {
      setBusy(`Reading ${file.name}. A large log can take a minute.`);
      const body = new FormData();
      body.append("file", file);
      await call<{ cases: number }>("/api/imports", "POST", body).then(
        (r) => { if (!r.cases) failed.push(`${file.name}: nothing matched a rule.`); },
        (e: Error) => failed.push(e.message),
      );
    }
    setBusy("");
    await refresh().catch(() => {});
    setProblem(failed.join(" "));
  }

  const shown = (cases ?? []).filter((c) => `${c.title} ${c.host} ${c.source}`.toLowerCase().includes(find.trim().toLowerCase()));

  useEffect(() => {
    const press = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey || (e.target as HTMLElement).closest("input, textarea")) return;
      if (e.key === "/") { e.preventDefault(); search.current?.focus(); }
      else if ((e.key === "j" || e.key === "k") && shown.length) {
        const i = shown.findIndex((c) => c.id === key) + (e.key === "j" ? 1 : -1);
        setSelected(shown[Math.min(shown.length - 1, Math.max(0, i))].id);
      }
    };
    window.addEventListener("keydown", press);
    return () => window.removeEventListener("keydown", press);
  });

  const empty = cases !== null && !cases.length;
  return (
    <div className={empty ? "app bare" : "app"}
      onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
      onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node)) setDragging(false); }}
      onDrop={(e) => { e.preventDefault(); setDragging(false); void upload([...e.dataTransfer.files]); }}>
      <aside>
        <div className="brand"><h1>CaseWeaver</h1><ThemeSwitch /></div>
        {!empty && cases && (
          <>
            <label className="find">
              <Search size={16} aria-hidden="true" />
              <input ref={search} type="search" placeholder="Case, machine or file" aria-label="Find a case" value={find}
                onChange={(e) => setFind(e.target.value)} />
            </label>
            <ul className="cases" aria-label="Cases">
              {shown.map((c) => (
                <motion.li key={c.id} layout="position">
                  <button className={`${c.severity} ${c.status}`} aria-current={c.id === key} onClick={() => setSelected(c.id)}>
                    {c.id === key && <motion.i layoutId="here" className="glide" />}
                    <span className="name">{c.title}</span>
                    <small>{c.host}, {c.findings} finding{c.findings === 1 ? "" : "s"}. {STATUS[c.status]}</small>
                  </button>
                </motion.li>
              ))}
              {!shown.length && <li className="soft">No case matches</li>}
            </ul>
            {mutes.length > 0 && (
              <details className="mutes">
                <summary>{mutes.length} muted rule{mutes.length === 1 ? "" : "s"}</summary>
                <ul>
                  {mutes.map((m) => (
                    <li key={m.id}>
                      <span>{m.title}<small>{m.image || "everywhere"}</small></span>
                      <button className="icon" aria-label={`Unmute ${m.title}`} onClick={() => void run(() => call(`/api/mutes/${m.id}`, "DELETE"))}><X size={14} /></button>
                    </li>
                  ))}
                </ul>
              </details>
            )}
            <p className="keys"><kbd>/</kbd> search <kbd>J</kbd><kbd>K</kbd> cases <kbd>Space</kbd> replay <kbd>T</kbd><kbd>I</kbd><kbd>F</kbd> verdict</p>
          </>
        )}
        <div className="tools">
          <button className="primary" onClick={() => picker.current?.click()}><Upload size={16} aria-hidden="true" />Add event log</button>
          {!empty && (
            <button onClick={() => { if (confirm("Remove every case and its decisions?")) void run(() => call("/api/imports", "DELETE")); }}>
              Clear all
            </button>
          )}
        </div>
        <input ref={picker} type="file" multiple hidden accept=".evtx,.xml,.json,.jsonl"
          onChange={(e) => { void upload([...(e.target.files ?? [])]); e.target.value = ""; }} />
      </aside>
      <AnimatePresence>
        {dragging && (
          <motion.div className="drop" aria-hidden="true" initial={{ opacity: 0, scale: 1.04 }} animate={{ opacity: 1, scale: 1 }} exit={{ opacity: 0 }}>
            <p>Drop the event log to weave it</p>
          </motion.div>
        )}
      </AnimatePresence>
      <main>
        {busy && <p className="notice" role="status">{busy}</p>}
        {problem && <p className="notice error" role="alert">{problem}</p>}
        {empty ? (
          <section className="empty">
            <div>
              <h2>Turn an event log into the story of an attack</h2>
              <p>Drop a Windows event log anywhere on this page. CaseWeaver checks it against 2,800 community detection rules, ties the hits to the processes behind them, and lets you replay what happened.</p>
              <div className="actions">
                <button className="primary" onClick={() => void run(() => call("/api/demo", "POST"))}>Load a sample intrusion</button>
                <button onClick={() => picker.current?.click()}>Open your own log</button>
              </div>
              <small>EVTX, event XML or JSON lines. Nothing leaves this computer.</small>
            </div>
            <Weave />
          </section>
        ) : (
          <AnimatePresence mode="wait">
            {current && (
              <motion.div key={current.id} initial={{ opacity: 0, x: 24 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0, x: -16 }}
                transition={{ duration: 0.22 }}>
                <CaseView case={current} run={run} />
              </motion.div>
            )}
          </AnimatePresence>
        )}
      </main>
    </div>
  );
}

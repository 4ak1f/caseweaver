import { useEffect, useState } from "react";
import { call } from "./api";

type Sample = { id: string; title: string; source: string; real: boolean };

/** Logs anyone can weave here or download and open in their own copy. */
export function Samples({ run }: { run: (action: () => Promise<unknown>) => Promise<void> }) {
  const [samples, setSamples] = useState<Sample[]>([]);
  useEffect(() => void call<Sample[]>("/api/samples").then(setSamples, () => {}), []);
  return (
    <ul className="samples">
      {samples.map((s) => (
        <li key={s.id}>
          <button className="text" onClick={(e) => { e.currentTarget.closest("details")?.removeAttribute("open"); void run(() => call(`/api/samples/${s.id}`, "POST")); }}>{s.title}</button>
          <small>
            {s.real ? <a href={s.source}>Real recording</a> : "Made-up events"}
            <a href={`/api/samples/${s.id}/file`} download aria-label={`Download the log: ${s.title}`}>Download</a>
          </small>
        </li>
      ))}
    </ul>
  );
}

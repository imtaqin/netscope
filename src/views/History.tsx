import { Clock, Trash2 } from "lucide-react";
import { duration, Empty } from "../lib";
import { Library } from "../mygo";
import { errorText, useApp } from "../store";

/** The scans the app saved, newest first. */
export function History() {
  const { history, openScan, refreshLibrary, toast, presets } = useApp();
  const remove = async (id: string) => {
    try { await Library.deleteScan(id); await refreshLibrary(); } catch (err) { toast(errorText(err), { error: true }); }
  };
  const label = (id: string) => presets.find((p) => p.id === id)?.label ?? id;
  return (
    <div className="page">
      <div className="page-head"><div><h1>History</h1><p>Every scan is saved. Open one to see the network as it was.</p></div></div>
      <div className="card" style={{ flex: 1, minHeight: 200, display: "flex", flexDirection: "column", overflow: "hidden" }}>
        {history.length === 0 ? <Empty icon={Clock} title="No scans yet">Your scans are listed here once you run one.</Empty> : (
          <div className="table-wrap">
            <table className="grid">
              <thead><tr><th>When</th><th>Targets</th><th>Ports</th><th>Online</th><th>New</th><th>Open ports</th><th>Took</th><th /></tr></thead>
              <tbody>{history.map((h) => (
                <tr key={h.id} onClick={() => void openScan(h.id)}>
                  <td>{new Date(h.startedAt).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}{h.canceled && <span className="badge warn" style={{ marginLeft: 6 }}>Stopped</span>}</td>
                  <td className="mono ellipsis" style={{ maxWidth: 240 }}>{h.targets}</td>
                  <td className="muted">{label(h.preset)}</td>
                  <td className="mono">{h.alive}<span className="faint"> / {h.scanned}</span></td>
                  <td className="mono" style={h.newDevices > 0 ? { color: "var(--accent)" } : undefined}>{h.newDevices}</td>
                  <td className="mono">{h.openPorts}</td>
                  <td className="mono muted">{duration(h.durationMs)}</td>
                  <td style={{ textAlign: "right" }}><button className="btn ghost icon sm" title="Delete this scan" onClick={(e) => { e.stopPropagation(); void remove(h.id); }}><Trash2 /></button></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

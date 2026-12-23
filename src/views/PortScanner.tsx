import { Channel } from "mygo-runtime";
import { ExternalLink, Lock, Play, ScanSearch, Square } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { duration, Empty, isRiskyPort, isWebPort, osColors, Switch, webURL } from "../lib";
import { OSLogo } from "../os";
import { System, Tools, type Port, type PortScanEvent, type PortScanResult } from "../mygo";
import { errorText, useApp } from "../store";

export function PortScanner() {
  const { presets, handoff, toast } = useApp();
  const [host, setHost] = useState("");
  const [preset, setPreset] = useState("standard");
  const [custom, setCustom] = useState("1-1024");
  const [timeoutMs, setTimeoutMs] = useState(700);
  const [banners, setBanners] = useState(true);
  const [running, setRunning] = useState(false);
  const [ports, setPorts] = useState<Record<number, Port>>({});
  const [progress, setProgress] = useState({ done: 0, total: 0 });
  const [result, setResult] = useState<PortScanResult | null>(null);
  const [error, setError] = useState("");
  const ch = useRef<Channel<PortScanEvent> | null>(null);

  const start = async (target = host) => {
    if (running || !target.trim()) return;
    setRunning(true); setPorts({}); setResult(null); setError(""); setProgress({ done: 0, total: 0 });
    const c = new Channel<PortScanEvent>((ev) => {
      if (ev.type === "port" && ev.port) { const p = ev.port; setPorts((m) => ({ ...m, [p.port]: p })); }
      else if (ev.type === "progress") setProgress({ done: ev.done, total: ev.total });
    });
    ch.current = c;
    try {
      const res = await Tools.portScan({ host: target.trim(), preset, custom, timeoutMs, concurrency: 300, banners }, c);
      setResult(res);
      setPorts(Object.fromEntries(res.ports.map((p) => [p.port, p])));
    } catch (err) {
      setError(errorText(err));
    } finally {
      setRunning(false);
      ch.current = null;
    }
  };

  // A device's "Port scan" button lands here with its address.
  useEffect(() => {
    if (handoff?.tool === "ports") { setHost(handoff.host); void start(handoff.host); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [handoff?.n]);
  useEffect(() => () => ch.current?.close(), []);

  const list = Object.values(ports).sort((a, b) => a.port - b.port);
  const pct = progress.total ? (progress.done / progress.total) * 100 : 0;
  const ip = result?.ip || host.trim();

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Port scanner</h1>
          <p>Scan one host in depth and identify the service behind every open port.</p>
        </div>
      </div>
      <div className="card card-pad col" style={{ gap: 12 }}>
        <div className="form-row">
          <label className="field grow" style={{ minWidth: 220 }}><span>Host</span>
            <input className="input mono" spellCheck={false} placeholder="192.168.1.1 or nas.local" value={host} disabled={running}
              onChange={(e) => setHost(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void start(); }} />
          </label>
          <label className="field"><span>Ports</span>
            <select className="select" value={preset} disabled={running} onChange={(e) => setPreset(e.target.value)}>
              {presets.filter((p) => p.id !== "none").map((p) => <option key={p.id} value={p.id}>{p.label}{p.count ? ` (${p.count.toLocaleString()})` : ""}</option>)}
            </select>
          </label>
          {preset === "custom" && (
            <label className="field"><span>List</span>
              <input className="input mono" style={{ width: 180 }} value={custom} disabled={running} onChange={(e) => setCustom(e.target.value)} placeholder="22,80,8000-8100" />
            </label>
          )}
          <label className="field"><span>Timeout (ms)</span>
            <input className="input" style={{ width: 96 }} type="number" min={100} max={10000} step={100} value={timeoutMs} disabled={running} onChange={(e) => setTimeoutMs(Number(e.target.value))} />
          </label>
          {running
            ? <button className="btn danger" onClick={() => ch.current?.close()}><Square />Stop</button>
            : <button className="btn primary" onClick={() => void start()} disabled={!host.trim()}><Play />Scan ports</button>}
        </div>
        <Switch on={banners} onChange={setBanners} disabled={running} label="Service and version detection" hint="Reads banners, HTTP responses and TLS certificates of open ports" />
        {running && (
          <div className="col" style={{ gap: 6 }}>
            <div className="progress"><i style={{ width: `${pct}%` }} /></div>
            <div className="scan-status"><span>Ports <b>{progress.done.toLocaleString()}/{progress.total.toLocaleString()}</b></span><span>Open <b>{list.length}</b></span></div>
          </div>
        )}
      </div>
      {error && <div className="err">{error}</div>}
      {result && (
        <div className="card card-pad statline">
          <div><small>Host</small><b>{result.ip}</b></div>
          <div><small>Open</small><b style={{ color: "var(--accent)" }}>{result.open}</b></div>
          <div><small>Closed</small><b>{result.closed.toLocaleString()}</b></div>
          <div><small>Filtered</small><b>{result.filtered.toLocaleString()}</b></div>
          <div><small>Took</small><b>{duration(result.durationMs)}</b></div>
          <div style={{ gridColumn: "span 2" }}><small>Operating system</small>
            <b style={{ fontFamily: "var(--font)", fontSize: 13 }} className="row"><OSLogo os={result.os} size={15} />{result.os.name}{result.os.confidence ? ` · ${result.os.confidence}%` : ""}</b>
          </div>
        </div>
      )}
      <div className="card" style={{ flex: 1, minHeight: 200, display: "flex", flexDirection: "column", overflow: "hidden" }}>
        {list.length === 0 ? (
          running ? <Empty icon={ScanSearch} title="Scanning…">Open ports appear here as they are found.</Empty>
            : result ? <Empty icon={ScanSearch} title="No open ports">{result.closed > 0 ? "The host is up, but nothing listens on the ports scanned." : "No port answered. The host may be down or behind a firewall."}</Empty>
            : <Empty icon={ScanSearch} title="Enter a host to scan">Pick a set of ports, or list your own.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="grid">
              <thead><tr><th>Port</th><th>Service</th><th>Product</th><th>Details</th><th>Latency</th><th /></tr></thead>
              <tbody>
                {list.map((p) => (
                  <tr key={p.port} style={{ cursor: "default" }}>
                    <td><span className="portnum" style={isRiskyPort(p.port) ? { color: "var(--warn)" } : undefined}>{p.port}</span><span className="faint mono">/{p.proto}</span></td>
                    <td>{p.service || <span className="faint">unknown</span>} {p.tls && <span className="badge accent" style={{ marginLeft: 4 }}><Lock size={10} />{p.tls.version}</span>}</td>
                    <td>{p.product || <span className="faint">—</span>} <span className="muted">{p.version}</span></td>
                    <td className="selectable" style={{ maxWidth: 380 }}>
                      {p.http?.title && <div className="ellipsis">“{p.http.title}”</div>}
                      {p.tls?.subject && <div className="muted ellipsis">cert: {p.tls.subject}{p.tls.selfSigned ? " (self-signed)" : ""}{p.tls.expired ? " · expired" : ""}</div>}
                      {p.banner && <div className="mono faint ellipsis">{p.banner}</div>}
                    </td>
                    <td className="lat">{p.latencyMs.toFixed(1)} ms</td>
                    <td style={{ textAlign: "right" }}>
                      {isWebPort(p.port, p.service) && <button className="btn ghost icon sm" title="Open in browser" onClick={() => System.openURL(webURL(ip, p.port, p.service, !!p.tls)).catch((e) => toast(errorText(e), { error: true }))}><ExternalLink /></button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

import { Channel } from "mygo-runtime";
import { Activity, BookUser, Calculator, FileSearch, Globe, Loader2, Play, Power, RefreshCw, Route, Square, Table2 } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Empty } from "../lib";
import { Tools, type ARPEntry, type DNSResult, type Hop, type HTTPReport, type PingReply, type PingStats, type SubnetInfo, type WhoisSection } from "../mygo";
import { errorText, useApp } from "../store";

const tools = [
  { id: "ping", label: "Ping", icon: Activity },
  { id: "trace", label: "Traceroute", icon: Route },
  { id: "dns", label: "DNS lookup", icon: BookUser },
  { id: "whois", label: "Whois", icon: FileSearch },
  { id: "http", label: "HTTP & TLS", icon: Globe },
  { id: "subnet", label: "Subnet calculator", icon: Calculator },
  { id: "wol", label: "Wake-on-LAN", icon: Power },
  { id: "arp", label: "ARP table", icon: Table2 },
] as const;
type ToolID = (typeof tools)[number]["id"];

export function ToolsPage() {
  const handoff = useApp((s) => s.handoff);
  const [tool, setTool] = useState<ToolID>("ping");
  useEffect(() => {
    if (handoff && tools.some((t) => t.id === handoff.tool)) setTool(handoff.tool as ToolID);
  }, [handoff?.n]); // eslint-disable-line react-hooks/exhaustive-deps
  const seed = handoff && handoff.tool === tool ? handoff : null;
  return (
    <div className="page">
      <div className="page-head"><div><h1>Tools</h1><p>Everything to look closer at a host or a name.</p></div></div>
      <div className="tools">
        <div className="tool-nav">
          {tools.map((t) => (
            <button key={t.id} className={`nav-item ${tool === t.id ? "active" : ""}`} onClick={() => setTool(t.id)}><t.icon />{t.label}</button>
          ))}
        </div>
        <div className="tool-body">
          {tool === "ping" && <Ping key={seed?.n} seed={seed?.host} />}
          {tool === "trace" && <Trace key={seed?.n} seed={seed?.host} />}
          {tool === "dns" && <Dns />}
          {tool === "whois" && <WhoisTool />}
          {tool === "http" && <HttpTool />}
          {tool === "subnet" && <Subnet />}
          {tool === "wol" && <Wol />}
          {tool === "arp" && <Arp />}
        </div>
      </div>
    </div>
  );
}

function RunButton({ running, onRun, onStop, disabled, label }: { running: boolean; onRun(): void; onStop?(): void; disabled?: boolean; label: string }) {
  if (running && onStop) return <button className="btn danger" onClick={onStop}><Square />Stop</button>;
  return <button className="btn primary" onClick={onRun} disabled={disabled || running}>{running ? <Loader2 className="spin" /> : <Play />}{label}</button>;
}

function Stat({ label, children }: { label: string; children: ReactNode }) {
  return <div><small>{label}</small><b>{children}</b></div>;
}

function Ping({ seed }: { seed?: string }) {
  const [host, setHost] = useState(seed ?? "");
  const [count, setCount] = useState(0);
  const [interval, setIntervalMs] = useState(1000);
  const [replies, setReplies] = useState<PingReply[]>([]);
  const [stats, setStats] = useState<PingStats | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const ch = useRef<Channel<PingReply> | null>(null);
  const start = async (target = host) => {
    if (running || !target.trim()) return;
    setRunning(true); setReplies([]); setStats(null); setError("");
    const c = new Channel<PingReply>((r) => setReplies((l) => [...l.slice(-299), r]));
    ch.current = c;
    try {
      setStats(await Tools.ping(target.trim(), count, interval, 2000, 32, c));
    } catch (err) { setError(errorText(err)); } finally { setRunning(false); ch.current = null; }
  };
  useEffect(() => { if (seed) void start(seed); return () => ch.current?.close(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const ok = replies.filter((r) => r.ok);
  const live = stats ?? (replies.length ? {
    sent: replies.length, received: ok.length, lossPct: (100 * (replies.length - ok.length)) / replies.length,
    minMs: ok.length ? Math.min(...ok.map((r) => r.rttMs)) : 0, maxMs: ok.length ? Math.max(...ok.map((r) => r.rttMs)) : 0,
    avgMs: ok.length ? ok.reduce((n, r) => n + r.rttMs, 0) / ok.length : 0, jitterMs: 0,
  } : null);
  const view = replies.slice(-80);
  const top = Math.max(1, ...view.map((r) => r.rttMs)) * 1.15;
  return (
    <>
      <div className="card card-pad form-row">
        <label className="field grow"><span>Host</span>
          <input className="input mono" spellCheck={false} value={host} disabled={running} placeholder="192.168.1.1 or example.com" onChange={(e) => setHost(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void start(); }} />
        </label>
        <label className="field"><span>Count</span>
          <select className="select" value={count} disabled={running} onChange={(e) => setCount(Number(e.target.value))}>
            <option value={0}>Until stopped</option><option value={4}>4</option><option value={10}>10</option><option value={50}>50</option><option value={100}>100</option>
          </select>
        </label>
        <label className="field"><span>Every</span>
          <select className="select" value={interval} disabled={running} onChange={(e) => setIntervalMs(Number(e.target.value))}>
            <option value={200}>0.2 s</option><option value={500}>0.5 s</option><option value={1000}>1 s</option><option value={5000}>5 s</option>
          </select>
        </label>
        <RunButton running={running} onRun={() => void start()} onStop={() => ch.current?.close()} disabled={!host.trim()} label="Ping" />
      </div>
      {error && <div className="err">{error}</div>}
      {live && (
        <div className="card card-pad col" style={{ gap: 12 }}>
          <div className="statline">
            <Stat label="Sent">{live.sent}</Stat><Stat label="Received">{live.received}</Stat>
            <Stat label="Loss"><span style={live.lossPct > 0 ? { color: "var(--danger)" } : undefined}>{live.lossPct.toFixed(0)}%</span></Stat>
            <Stat label="Min">{live.minMs.toFixed(1)} ms</Stat><Stat label="Avg">{live.avgMs.toFixed(1)} ms</Stat><Stat label="Max">{live.maxMs.toFixed(1)} ms</Stat>
            {stats && <Stat label="Jitter">{stats.jitterMs.toFixed(1)} ms</Stat>}
          </div>
          <svg className="chart" viewBox="0 0 800 110" preserveAspectRatio="none">
            <line x1="0" y1="109" x2="800" y2="109" /><line x1="0" y1="55" x2="800" y2="55" strokeDasharray="3 5" />
            <polyline vectorEffect="non-scaling-stroke" points={view.map((r, i) => r.ok ? `${(i / Math.max(view.length - 1, 1)) * 800},${105 - (r.rttMs / top) * 100}` : "").filter(Boolean).join(" ")} />
            {view.map((r, i) => !r.ok && <circle key={r.seq} className="loss" cx={(i / Math.max(view.length - 1, 1)) * 800} cy="104" r="3" />)}
          </svg>
        </div>
      )}
      <div className="card" style={{ flex: 1, minHeight: 160, display: "flex" }}>
        {replies.length === 0 ? <Empty icon={Activity} title="Measure latency and packet loss">Replies and a live chart appear here.</Empty> : (
          <pre className="out">{replies.slice(-200).map((r) => r.ok
            ? `#${String(r.seq).padStart(3)}  reply from ${r.from}  time=${r.rttMs.toFixed(1)} ms  ttl=${r.ttl}`
            : `#${String(r.seq).padStart(3)}  ${r.error}`).reverse().join("\n")}</pre>
        )}
      </div>
    </>
  );
}

function Trace({ seed }: { seed?: string }) {
  const [host, setHost] = useState(seed ?? "");
  const [hops, setHops] = useState<Hop[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const ch = useRef<Channel<Hop> | null>(null);
  const start = async (target = host) => {
    if (running || !target.trim()) return;
    setRunning(true); setHops([]); setError("");
    const c = new Channel<Hop>((h) => setHops((l) => [...l, h]));
    ch.current = c;
    try { await Tools.traceroute(target.trim(), 30, 1500, c); } catch (err) { setError(errorText(err)); } finally { setRunning(false); ch.current = null; }
  };
  useEffect(() => { if (seed) void start(seed); return () => ch.current?.close(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const best = (h: Hop) => { const v = h.rtts.filter((x) => x >= 0); return v.length ? Math.min(...v) : -1; };
  const top = Math.max(1, ...hops.map(best));
  return (
    <>
      <div className="card card-pad form-row">
        <label className="field grow"><span>Host</span>
          <input className="input mono" spellCheck={false} value={host} disabled={running} placeholder="8.8.8.8 or example.com" onChange={(e) => setHost(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void start(); }} />
        </label>
        <RunButton running={running} onRun={() => void start()} onStop={() => ch.current?.close()} disabled={!host.trim()} label="Trace route" />
      </div>
      {error && <div className="err">{error}</div>}
      <div className="card" style={{ flex: 1, minHeight: 200, display: "flex", flexDirection: "column", overflow: "hidden" }}>
        {hops.length === 0 ? <Empty icon={Route} title={running ? "Tracing…" : "See every router on the way"}>Each hop is probed three times.</Empty> : (
          <div className="table-wrap">
            <table className="grid">
              <thead><tr><th>Hop</th><th>Address</th><th>Name</th><th>Probes</th><th style={{ width: "26%" }}>Latency</th></tr></thead>
              <tbody>
                {hops.map((h) => (
                  <tr key={h.ttl} style={{ cursor: "default" }}>
                    <td className="mono">{h.ttl}</td>
                    <td className="mono selectable">{h.ip || <span className="faint">* * *</span>}{h.reached && <span className="badge accent" style={{ marginLeft: 6 }}>Destination</span>}</td>
                    <td className="selectable muted">{h.host || "—"}</td>
                    <td className="mono muted">{h.rtts.map((r) => (r < 0 ? "*" : `${r.toFixed(1)}`)).join("  ")}</td>
                    <td>{best(h) >= 0 && <div className="hopbar" style={{ width: `${Math.max(2, (best(h) / top) * 100)}%` }} />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

const recordTypes = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV", "CAA"];

function Dns() {
  const [name, setName] = useState("");
  const [types, setTypes] = useState<Set<string>>(new Set(["A", "AAAA", "MX", "NS", "TXT"]));
  const [server, setServer] = useState("");
  const [sys, setSys] = useState("");
  const [res, setRes] = useState<DNSResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => { Tools.systemDNS().then(setSys).catch(() => {}); }, []);
  const run = async () => {
    if (!name.trim()) return;
    setBusy(true); setError("");
    try { setRes(await Tools.dnsLookup(name.trim(), [...types], server)); } catch (err) { setError(errorText(err)); setRes(null); } finally { setBusy(false); }
  };
  return (
    <>
      <div className="card card-pad col" style={{ gap: 10 }}>
        <div className="form-row">
          <label className="field grow"><span>Name or address</span>
            <input className="input mono" spellCheck={false} value={name} placeholder="example.com or 8.8.8.8" onChange={(e) => setName(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void run(); }} />
          </label>
          <label className="field"><span>Server</span>
            <select className="select" value={server} onChange={(e) => setServer(e.target.value)}>
              <option value="">System ({sys || "…"})</option><option value="1.1.1.1">Cloudflare 1.1.1.1</option><option value="8.8.8.8">Google 8.8.8.8</option><option value="9.9.9.9">Quad9 9.9.9.9</option>
            </select>
          </label>
          <RunButton running={busy} onRun={() => void run()} disabled={!name.trim()} label="Look up" />
        </div>
        <div className="chips">
          {recordTypes.map((t) => (
            <button key={t} className={`chip ${types.has(t) ? "on" : ""}`} onClick={() => setTypes((s) => { const c = new Set(s); c.has(t) ? c.delete(t) : c.add(t); return c; })}>{t}</button>
          ))}
        </div>
      </div>
      {error && <div className="err">{error}</div>}
      <div className="card" style={{ flex: 1, minHeight: 200, display: "flex", flexDirection: "column", overflow: "hidden" }}>
        {!res ? <Empty icon={BookUser} title="Query any record type">An address is looked up in reverse.</Empty> : (
          <>
            <div className="card-pad muted" style={{ borderBottom: "1px solid var(--border)" }}>
              <span className="mono">{res.query}</span> · answered by <span className="mono">{res.server}</span> in {res.elapsedMs.toFixed(0)} ms
              {res.notes.map((n) => <span key={n} className="badge warn" style={{ marginLeft: 8 }}>{n}</span>)}
            </div>
            {res.records.length === 0 ? <Empty icon={BookUser} title="No records">The server has none of the types asked for.</Empty> : (
              <div className="table-wrap">
                <table className="grid">
                  <thead><tr><th>Type</th><th>Name</th><th>Value</th><th>TTL</th></tr></thead>
                  <tbody>{res.records.map((r, i) => (
                    <tr key={i} style={{ cursor: "default" }}>
                      <td><span className="badge accent">{r.type}</span></td><td className="mono selectable">{r.name}</td>
                      <td className="mono selectable" style={{ overflowWrap: "anywhere" }}>{r.value}</td><td className="mono muted">{r.ttl}</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            )}
          </>
        )}
      </div>
    </>
  );
}

function WhoisTool() {
  const [q, setQ] = useState("");
  const [res, setRes] = useState<WhoisSection[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = async () => {
    if (!q.trim()) return;
    setBusy(true); setError("");
    try { setRes(await Tools.whois(q.trim())); } catch (err) { setError(errorText(err)); setRes(null); } finally { setBusy(false); }
  };
  return (
    <>
      <div className="card card-pad form-row">
        <label className="field grow"><span>Domain, address or AS number</span>
          <input className="input mono" spellCheck={false} value={q} placeholder="example.com, 1.1.1.1, AS13335" onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void run(); }} />
        </label>
        <RunButton running={busy} onRun={() => void run()} disabled={!q.trim()} label="Look up" />
      </div>
      {error && <div className="err">{error}</div>}
      <div className="card" style={{ flex: 1, minHeight: 200, display: "flex", flexDirection: "column", overflow: "hidden" }}>
        {!res ? <Empty icon={FileSearch} title="Who registered it">Follows referrals from IANA to the registry and the registrar.</Empty>
          : <pre className="out">{res.map((s) => `# ${s.server}\n\n${s.text.trim()}`).join("\n\n\n")}</pre>}
      </div>
    </>
  );
}

const securityHeaders = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"];

function HttpTool() {
  const [url, setUrl] = useState("");
  const [rep, setRep] = useState<HTTPReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = async () => {
    if (!url.trim()) return;
    setBusy(true); setError("");
    try { setRep(await Tools.inspectHTTP(url.trim())); } catch (err) { setError(errorText(err)); setRep(null); } finally { setBusy(false); }
  };
  const have = new Set(rep?.headers.map((h) => h.name.toLowerCase()));
  return (
    <>
      <div className="card card-pad form-row">
        <label className="field grow"><span>URL</span>
          <input className="input mono" spellCheck={false} value={url} placeholder="https://192.168.1.1 or example.com" onChange={(e) => setUrl(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void run(); }} />
        </label>
        <RunButton running={busy} onRun={() => void run()} disabled={!url.trim()} label="Inspect" />
      </div>
      {error && <div className="err">{error}</div>}
      {!rep ? <div className="card" style={{ flex: 1, display: "flex" }}><Empty icon={Globe} title="Inspect a web server">Status, redirects, headers, certificate and timing.</Empty></div> : (
        <div className="col" style={{ gap: 12, overflow: "auto" }}>
          <div className="card card-pad statline">
            <Stat label="Status"><span style={{ color: rep.status < 400 ? "var(--accent)" : "var(--danger)" }}>{rep.status}</span> <span className="muted" style={{ fontSize: 12 }}>{rep.statusText}</span></Stat>
            <Stat label="Protocol">{rep.proto}</Stat><Stat label="DNS">{rep.dnsMs.toFixed(0)} ms</Stat><Stat label="Connect">{rep.connectMs.toFixed(0)} ms</Stat>
            <Stat label="TLS">{rep.tls ? `${rep.tlsMs.toFixed(0)} ms` : "—"}</Stat><Stat label="First byte">{rep.ttfbMs.toFixed(0)} ms</Stat><Stat label="Total">{rep.totalMs.toFixed(0)} ms</Stat>
          </div>
          <div className="card card-pad">
            <h4 className="card-title">Response</h4>
            <dl className="kv">
              <dt>Final URL</dt><dd className="mono">{rep.finalUrl}</dd>
              <dt>Server address</dt><dd className="mono">{rep.remoteAddr}</dd>
              {rep.title && <><dt>Title</dt><dd>{rep.title}</dd></>}
              <dt>Body</dt><dd>{rep.bytes.toLocaleString()} bytes read</dd>
              {rep.redirects.length > 0 && <><dt>Redirects</dt><dd>{rep.redirects.map((r, i) => <div key={i}><span className="badge">{r.status}</span> <span className="mono">{r.url}</span></div>)}</dd></>}
            </dl>
          </div>
          {rep.tls && (
            <div className="card card-pad">
              <h4 className="card-title">Certificate</h4>
              <dl className="kv">
                <dt>Trust</dt><dd>{rep.trusted ? <span className="badge accent">Trusted</span> : <><span className="badge danger">Not trusted</span> <span className="muted">{rep.tlsError}</span></>}</dd>
                <dt>Subject</dt><dd>{rep.tls.subject}</dd><dt>Issuer</dt><dd>{rep.tls.issuer}</dd>
                <dt>Valid until</dt><dd>{new Date(rep.tls.notAfter).toLocaleDateString()} · {rep.tls.expired ? <span style={{ color: "var(--danger)" }}>expired</span> : `${rep.tls.daysLeft} days left`}</dd>
                <dt>Protocol</dt><dd className="mono">{rep.tls.version} · {rep.tls.cipher}</dd>
                {rep.tls.sans.length > 0 && <><dt>Names</dt><dd className="mono">{rep.tls.sans.join(", ")}</dd></>}
                {rep.chain.length > 1 && <><dt>Chain</dt><dd>{rep.chain.join(" → ")}</dd></>}
              </dl>
            </div>
          )}
          <div className="card card-pad">
            <h4 className="card-title">Security headers</h4>
            <div className="chips">{securityHeaders.map((h) => <span key={h} className={`badge ${have.has(h.toLowerCase()) ? "accent" : "warn"}`}>{have.has(h.toLowerCase()) ? "✓" : "✗"} {h}</span>)}</div>
          </div>
          <div className="card card-pad">
            <h4 className="card-title">Headers</h4>
            <dl className="kv" style={{ gridTemplateColumns: "210px 1fr" }}>
              {rep.headers.map((h, i) => <span key={i} style={{ display: "contents" }}><dt className="mono">{h.name}</dt><dd className="mono">{h.value}</dd></span>)}
            </dl>
          </div>
        </div>
      )}
    </>
  );
}

function Subnet() {
  const interfaces = useApp((s) => s.interfaces);
  const first = interfaces.find((i) => i.primary);
  const [spec, setSpec] = useState(first ? `${first.ip}/${first.prefix}` : "192.168.1.10/24");
  const [info, setInfo] = useState<SubnetInfo | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const t = setTimeout(() => { Tools.subnet(spec).then((i) => { setInfo(i); setError(""); }).catch((e) => { setError(errorText(e)); setInfo(null); }); }, 150);
    return () => clearTimeout(t);
  }, [spec]);
  const setTargets = useApp((s) => s.setTargets);
  const go = useApp((s) => s.go);
  return (
    <>
      <div className="card card-pad form-row">
        <label className="field grow"><span>Address and prefix or netmask</span>
          <input className="input mono" spellCheck={false} value={spec} onChange={(e) => setSpec(e.target.value)} placeholder="10.0.0.5/22 or 10.0.0.5 255.255.252.0" />
        </label>
        {info && info.prefix >= 16 && <button className="btn" onClick={() => { setTargets(info.cidr); go("devices"); }}>Scan this network</button>}
      </div>
      {error && <div className="err">{error}</div>}
      {info && (
        <div className="card card-pad">
          <dl className="kv" style={{ gridTemplateColumns: "160px 1fr" }}>
            <dt>Network</dt><dd className="mono">{info.cidr}</dd>
            <dt>Netmask</dt><dd className="mono">{info.netmask}</dd>
            <dt>Wildcard</dt><dd className="mono">{info.wildcard}</dd>
            <dt>Broadcast</dt><dd className="mono">{info.broadcast}</dd>
            <dt>Usable range</dt><dd className="mono">{info.firstHost} – {info.lastHost}</dd>
            <dt>Usable hosts</dt><dd className="mono">{info.hosts.toLocaleString()} <span className="faint">of {info.addresses.toLocaleString()} addresses</span></dd>
            <dt>Class and scope</dt><dd>Class {info.class} · {info.scope}</dd>
            <dt>Address (binary)</dt><dd className="mono">{info.binaryIp}</dd>
            <dt>Mask (binary)</dt><dd className="mono">{info.binaryMask}</dd>
            <dt>Hex / decimal</dt><dd className="mono">{info.hex} · {info.decimal}</dd>
            <dt>Reverse DNS name</dt><dd className="mono">{info.reverseDns}</dd>
          </dl>
        </div>
      )}
    </>
  );
}

function Wol() {
  const devices = useApp((s) => s.devices);
  const toast = useApp((s) => s.toast);
  const [mac, setMac] = useState("");
  const known = Object.values(devices).filter((d) => d.mac).slice(0, 60);
  const send = async (m = mac) => {
    try { const n = await Tools.wakeOnLAN(m); toast(`Wake-up packet sent to ${m} (${n} broadcasts)`); } catch (err) { toast(errorText(err), { error: true }); }
  };
  return (
    <>
      <div className="card card-pad form-row">
        <label className="field grow"><span>MAC address</span>
          <input className="input mono" spellCheck={false} value={mac} placeholder="aa:bb:cc:dd:ee:ff" onChange={(e) => setMac(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void send(); }} />
        </label>
        <button className="btn primary" disabled={!mac.trim()} onClick={() => void send()}><Power />Wake up</button>
      </div>
      <div className="card" style={{ flex: 1, minHeight: 160, display: "flex", flexDirection: "column", overflow: "hidden" }}>
        {known.length === 0 ? <Empty icon={Power} title="Wake a sleeping computer">Devices from your scans are listed here. The computer must have Wake-on-LAN enabled.</Empty> : (
          <div className="table-wrap">
            <table className="grid">
              <thead><tr><th>Device</th><th>MAC address</th><th>Last address</th><th /></tr></thead>
              <tbody>{known.map((d) => (
                <tr key={d.key} style={{ cursor: "default" }}>
                  <td>{d.customName || d.hostname || d.vendor || "Unknown"}</td><td className="mono">{d.mac}</td><td className="mono muted">{d.ip}</td>
                  <td style={{ textAlign: "right" }}><button className="btn sm" onClick={() => void send(d.mac)}><Power />Wake</button></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

function Arp() {
  const [rows, setRows] = useState<ARPEntry[] | null>(null);
  const [error, setError] = useState("");
  const load = () => { Tools.arpTable().then((r) => { setRows(r); setError(""); }).catch((e) => setError(errorText(e))); };
  useEffect(load, []);
  return (
    <>
      <div className="row"><span className="muted grow">The addresses this computer has talked to recently, from the system's neighbor cache.</span><button className="btn" onClick={load}><RefreshCw />Refresh</button></div>
      {error && <div className="err">{error}</div>}
      <div className="card" style={{ flex: 1, minHeight: 200, display: "flex", flexDirection: "column", overflow: "hidden" }}>
        {!rows || rows.length === 0 ? <Empty icon={Table2} title="No entries" /> : (
          <div className="table-wrap">
            <table className="grid">
              <thead><tr><th>Address</th><th>MAC address</th><th>Vendor</th><th>Type</th></tr></thead>
              <tbody>{rows.map((r, i) => (
                <tr key={i} style={{ cursor: "default" }}>
                  <td className="mono selectable">{r.ip}</td><td className="mono selectable">{r.mac}</td><td>{r.vendor || <span className="faint">—</span>}</td><td><span className="badge">{r.type}</span></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

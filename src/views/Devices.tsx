import {
  ArrowDown, ArrowUp, ChevronDown, Download, FileJson, FileSpreadsheet, FileText, History as HistoryIcon, LayoutGrid, List,
  Play, Radar, Search, Share2, SlidersHorizontal, Square, Star, Waypoints,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { deviceTypes, duration, Empty, isRiskyPort, isWebPort, latency, nameOf, osColors, osLabels, Popover, Seg, Switch, TypeIcon, typeOf, ago } from "../lib";
import { FamilyLogo, OSLogo } from "../os";
import { Library, Scanner, type Device, type Host, type ScanOptions, type TargetInfo } from "../mygo";
import { errorText, useApp, type Profile } from "../store";
import { DeviceDrawer } from "./DeviceDrawer";

export interface Row { host: Host; device?: Device; offline: boolean }

type SortKey = "ip" | "name" | "vendor" | "os" | "latency" | "ports";

/** A device of the inventory that the scan did not find. */
function ghost(d: Device): Host {
  return {
    ip: d.ip, ipNum: d.ip.split(".").reduce((n, o) => n * 256 + Number(o), 0), mac: d.mac, vendor: d.vendor, randomMac: false,
    hostname: d.hostname, names: [], latencyMs: -1, ttl: 0, methods: [],
    os: { family: d.osFamily || "unknown", name: d.osName || "Unknown", version: "", confidence: 0, evidence: [] },
    deviceType: d.deviceType || "unknown", model: "", ports: [], portsDone: true, netbios: null, smb: null, upnp: null,
    services: [], isGateway: false, isSelf: false, done: true, key: d.key, isNew: false, firstSeen: d.firstSeen,
  };
}

export function Devices() {
  const { hosts, devices, scan, settings, selected, select, saveSettings, history } = useApp();
  const openScan = useApp((s) => s.openScan);
  const toast = useApp((s) => s.toast);
  const [query, setQuery] = useState("");
  const [types, setTypes] = useState<Set<string>>(new Set());
  const [onlyNew, setOnlyNew] = useState(false);
  const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 }>({ key: "ip", dir: 1 });
  const view = settings?.view ?? "table";
  const showOffline = (settings?.showOffline ?? false) && !scan.viewing;

  const rows = useMemo<Row[]>(() => {
    const out: Row[] = Object.values(hosts).map((h) => ({ host: h, device: devices[h.key], offline: false }));
    if (showOffline && !scan.running) {
      const present = new Set(out.map((r) => r.host.key));
      for (const d of Object.values(devices)) {
        if (!present.has(d.key) && d.ip) out.push({ host: ghost(d), device: d, offline: true });
      }
    }
    return out;
  }, [hosts, devices, showOffline, scan.running]);

  const online = rows.filter((r) => !r.offline);
  const typeCounts = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of online) m.set(typeOf(r.host, r.device).id, (m.get(typeOf(r.host, r.device).id) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [online]);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = rows.filter((r) => {
      const h = r.host;
      if (types.size > 0 && !types.has(typeOf(h, r.device).id)) return false;
      if (onlyNew && !h.isNew) return false;
      if (!q) return true;
      const hay = [h.ip, h.mac, h.vendor, h.hostname, r.device?.customName, r.device?.notes, h.os.name, h.model,
        typeOf(h, r.device).label, ...h.ports.map((p) => `${p.port} ${p.service} ${p.product}`), ...h.names.map((n) => n.name)]
        .join(" ").toLowerCase();
      return q.split(/\s+/).every((w) => hay.includes(w));
    });
    const val = (r: Row): string | number => {
      switch (sort.key) {
        case "name": return nameOf(r.host, r.device).toLowerCase();
        case "vendor": return (r.host.vendor || "\uffff").toLowerCase();
        case "os": return r.host.os.name.toLowerCase();
        case "latency": return r.host.latencyMs < 0 ? 1e9 : r.host.latencyMs;
        case "ports": return -r.host.ports.length;
        default: return r.host.ipNum;
      }
    };
    return list.sort((a, b) => {
      if (a.offline !== b.offline) return a.offline ? 1 : -1;
      const x = val(a), y = val(b);
      return (x < y ? -1 : x > y ? 1 : a.host.ipNum - b.host.ipNum) * sort.dir;
    });
  }, [rows, query, types, onlyNew, sort]);

  const selectedRow = rows.find((r) => r.host.ip === selected);

  const exportAs = async (format: string) => {
    try {
      const path = await Library.export(format, `Network scan of ${scan.summary?.targets ?? "devices"}`, shown.map((r) => r.host));
      if (path) toast(`Exported ${shown.length} devices`, { path });
    } catch (err) {
      toast(errorText(err), { error: true });
    }
  };

  const th = (key: SortKey, label: string) => (
    <th className="sortable" onClick={() => setSort((s) => ({ key, dir: s.key === key ? (s.dir === 1 ? -1 : 1) : 1 }))}>
      {label}{sort.key === key && (sort.dir === 1 ? <ArrowUp /> : <ArrowDown />)}
    </th>
  );

  return (
    <div className="page" style={{ paddingRight: selectedRow ? 482 : undefined }}>
      <ScanBar />
      {scan.error && <div className="err">{scan.error}</div>}
      {scan.viewing && (
        <div className="card card-pad row">
          <HistoryIcon size={15} className="muted" />
          <span>Showing a saved scan from <b>{new Date(scan.summary?.startedAt ?? "").toLocaleString()}</b></span>
          <span className="grow" />
          {history[0] && <button className="btn sm" onClick={() => void openScan(history[0]!.id)}>Back to latest</button>}
        </div>
      )}
      <Stats rows={online} />

      <div className="toolbar">
        <div className="input-wrap" style={{ width: 250 }}>
          <Search />
          <input className="input" placeholder="Search name, address, vendor, port…" value={query} onChange={(e) => setQuery(e.target.value)} />
        </div>
        <div className="chips">
          {typeCounts.map(([id, n]) => {
            const meta = deviceTypes[id] ?? deviceTypes.unknown!;
            const on = types.has(id);
            return (
              <button key={id} className={`chip ${on ? "on" : ""}`} onClick={() => setTypes((s) => { const c = new Set(s); on ? c.delete(id) : c.add(id); return c; })}>
                <meta.icon />{meta.label} <span className="faint">{n}</span>
              </button>
            );
          })}
          {online.some((r) => r.host.isNew) && (
            <button className={`chip ${onlyNew ? "on" : ""}`} onClick={() => setOnlyNew((v) => !v)}>New only</button>
          )}
        </div>
        <span className="grow" />
        <Switch on={settings?.showOffline ?? false} onChange={(v) => void saveSettings({ showOffline: v })} label="Offline" />
        <Seg value={view} onChange={(v) => void saveSettings({ view: v })} options={[
          { id: "table", label: <List />, title: "Table" },
          { id: "grid", label: <LayoutGrid />, title: "Cards" },
          { id: "map", label: <Waypoints />, title: "Map" },
        ]} />
        <Popover button={(_, toggle) => <button className="btn" onClick={toggle} disabled={shown.length === 0}><Download />Export<ChevronDown /></button>}>
          {(close) => (
            <>
              <button onClick={() => { close(); void exportAs("csv"); }}><FileSpreadsheet />CSV spreadsheet</button>
              <button onClick={() => { close(); void exportAs("html"); }}><FileText />HTML report</button>
              <button onClick={() => { close(); void exportAs("json"); }}><FileJson />JSON data</button>
            </>
          )}
        </Popover>
      </div>

      <div className="card" style={{ flex: 1, minHeight: 240, display: "flex", flexDirection: "column", overflow: "hidden" }}>
        {shown.length === 0 ? (
          scan.running ? (
            <Empty icon={Radar} title="Looking for devices…">Hosts appear here as they answer.</Empty>
          ) : rows.length === 0 ? (
            <Empty icon={Radar} title="No scan yet">Press Scan to find every device on your network, what it is, and which ports it has open.</Empty>
          ) : (
            <Empty icon={Search} title="Nothing matches">Clear the search or the filters to see all {rows.length} devices.</Empty>
          )
        ) : view === "table" ? (
          <div className="table-wrap">
            <table className="grid">
              <thead>
                <tr>
                  {th("name", "Device")}{th("ip", "Address")}{th("vendor", "Hardware")}{th("os", "Operating system")}{th("ports", "Open ports")}{th("latency", "Latency")}
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => <DeviceRow key={r.host.key || r.host.ip} row={r} selected={r.host.ip === selected} onClick={() => select(r.host.ip === selected ? null : r.host.ip)} />)}
              </tbody>
            </table>
          </div>
        ) : view === "grid" ? (
          <div style={{ overflow: "auto" }}>
            <div className="cards">
              {shown.map((r) => {
                const h = r.host, meta = typeOf(h, r.device);
                return (
                  <div key={h.key || h.ip} className={`dcard ${h.ip === selected ? "sel" : ""}`} style={r.offline ? { opacity: 0.5 } : undefined} onClick={() => select(h.ip === selected ? null : h.ip)}>
                    <div className="name-cell">
                      <TypeIcon meta={meta} os={h.os} />
                      <div className="grow">
                        <div className="t ellipsis">{nameOf(h, r.device)}</div>
                        <div className="s mono">{h.ip}</div>
                      </div>
                      {h.isNew && <span className="badge accent">New</span>}
                    </div>
                    <div className="s muted row" style={{ gap: 6, minWidth: 0 }}>{h.os.family !== "unknown" && <OSLogo os={h.os} size={13} />}<span className="ellipsis">{h.os.family !== "unknown" ? h.os.name : meta.label}{h.vendor ? ` · ${h.vendor}` : ""}</span></div>
                    <PortChips host={h} max={5} />
                  </div>
                );
              })}
            </div>
          </div>
        ) : (
          <NetworkMap rows={shown} selected={selected} onSelect={(ip) => select(ip === selected ? null : ip)} />
        )}
      </div>
      {selectedRow && <DeviceDrawer row={selectedRow} onClose={() => select(null)} />}
    </div>
  );
}

function DeviceRow({ row, selected, onClick }: { row: Row; selected: boolean; onClick(): void }) {
  const h = row.host, d = row.device, meta = typeOf(h, d);
  const name = nameOf(h, d);
  return (
    <tr className={`${selected ? "sel" : ""} ${row.offline ? "off" : ""}`} onClick={onClick}>
      <td>
        <div className="name-cell">
          <TypeIcon meta={meta} os={h.os} />
          <div style={{ minWidth: 0 }}>
            <div className="t row" style={{ gap: 6 }}>
              <span className="ellipsis" style={{ maxWidth: 220 }}>{name === h.ip ? meta.label : name}</span>
              {d?.favorite && <Star className="star" />}
              {h.isSelf && <span className="badge info">This PC</span>}
              {h.isGateway && <span className="badge">Gateway</span>}
              {h.isNew && <span className="badge accent">New</span>}
              {row.offline && <span className="badge">Offline · {ago(d?.lastSeen ?? "")}</span>}
            </div>
            <div className="s ellipsis" style={{ maxWidth: 260 }}>{name === h.ip ? (h.model || "No name given") : `${meta.label}${h.model ? ` · ${h.model}` : ""}`}</div>
          </div>
        </div>
      </td>
      <td><span className="mono">{h.ip}</span></td>
      <td>
        <div className="ellipsis" style={{ maxWidth: 190 }}>{h.vendor || (h.randomMac ? "Private address" : "—")}</div>
        <div className="mono faint">{h.mac || "—"}</div>
      </td>
      <td>
        {h.os.family === "unknown" ? <span className="faint">{h.done || row.offline ? "Unknown" : "…"}</span> : (
          <>
            <div className="row" style={{ gap: 6 }}>
              <OSLogo os={h.os} size={15} />
              <span className="ellipsis" style={{ maxWidth: 200 }}>{h.os.name}</span>
            </div>
            {h.os.confidence > 0 && <div className="faint" style={{ fontSize: 11 }}>{h.os.confidence}%<span className="conf"><i style={{ width: `${h.os.confidence}%` }} /></span></div>}
          </>
        )}
      </td>
      <td><PortChips host={h} max={6} /></td>
      <td><span className="lat">{latency(h.latencyMs)}</span></td>
    </tr>
  );
}

export function PortChips({ host, max }: { host: Host; max: number }) {
  if (host.ports.length === 0) return <span className="faint">{host.portsDone || host.done ? "—" : "…"}</span>;
  return (
    <div className="ports">
      {host.ports.slice(0, max).map((p) => (
        <span key={p.port} className={`port ${isWebPort(p.port, p.service) ? "web" : isRiskyPort(p.port) ? "risky" : ""}`} title={[p.service, p.product, p.version].filter(Boolean).join(" · ")}>{p.port}</span>
      ))}
      {host.ports.length > max && <span className="port">+{host.ports.length - max}</span>}
    </div>
  );
}

function Stats({ rows }: { rows: Row[] }) {
  const { scan } = useApp();
  const ports = rows.reduce((n, r) => n + r.host.ports.length, 0);
  const fresh = rows.filter((r) => r.host.isNew).length;
  const withPorts = rows.filter((r) => r.host.ports.length > 0).length;
  const os = new Map<string, number>();
  for (const r of rows) os.set(r.host.os.family, (os.get(r.host.os.family) ?? 0) + 1);
  const mix = [...os.entries()].sort((a, b) => (a[0] === "unknown" ? 1 : b[0] === "unknown" ? -1 : b[1] - a[1]));
  const avg = rows.filter((r) => r.host.latencyMs >= 0);
  const mean = avg.length ? avg.reduce((n, r) => n + r.host.latencyMs, 0) / avg.length : -1;
  return (
    <div className="stats">
      <div className="card stat">
        <div className="label">Online</div>
        <div className="value">{rows.length}</div>
        <div className="sub">{scan.total > 0 && scan.running ? `of ${scan.total} addresses` : scan.summary ? `of ${scan.summary.scanned} scanned` : "devices"}</div>
      </div>
      <div className="card stat">
        <div className="label">New</div>
        <div className="value" style={fresh > 0 ? { color: "var(--accent)" } : undefined}>{fresh}</div>
        <div className="sub">not seen before</div>
      </div>
      <div className="card stat">
        <div className="label">Open ports</div>
        <div className="value">{ports}</div>
        <div className="sub">on {withPorts} device{withPorts === 1 ? "" : "s"}</div>
      </div>
      <div className="card stat">
        <div className="label">Avg latency</div>
        <div className="value">{mean < 0 ? "—" : mean < 10 ? mean.toFixed(1) : Math.round(mean)}<span style={{ fontSize: 13, color: "var(--muted)", fontWeight: 400 }}>{mean < 0 ? "" : " ms"}</span></div>
        <div className="sub">{scan.summary && !scan.running ? `scan took ${duration(scan.summary.durationMs)}` : " "}</div>
      </div>
      <div className="card stat wide">
        <div className="label">Operating systems</div>
        <div className="mixbar">
          {mix.map(([f, n]) => <i key={f} style={{ width: `${(n / Math.max(rows.length, 1)) * 100}%`, background: osColors[f] }} />)}
        </div>
        <div className="legend">
          {mix.length === 0 ? <span>No devices yet</span> : mix.map(([f, n]) => <span key={f}><FamilyLogo family={f} size={13} />{osLabels[f] ?? f} {n}</span>)}
        </div>
      </div>
    </div>
  );
}

function ScanBar() {
  const { targets, setTargets, scan, settings, interfaces, presets, startScan, stopScan, setProfile, saveSettings } = useApp();
  const [info, setInfo] = useState<TargetInfo | null>(null);
  useEffect(() => {
    if (!targets.trim()) { setInfo(null); return; }
    const t = setTimeout(() => { Scanner.describe(targets).then(setInfo).catch(() => setInfo(null)); }, 200);
    return () => clearTimeout(t);
  }, [targets]);
  if (!settings) return null;
  const opts = settings.scan;
  const setOpt = (patch: Partial<ScanOptions>) => void saveSettings({ profile: "custom", scan: { ...opts, ...patch } });
  const nets = interfaces.filter((i) => i.up && i.cidr && i.type !== "loopback" && i.prefix < 32);
  const pct = scan.total > 0 ? Math.min(100, (scan.scanned / scan.total) * 70 + (scan.alive > 0 ? (scan.profiled / scan.alive) * 30 : 0)) : 0;
  const bad = !!info?.error || !targets.trim();

  return (
    <div className="col" style={{ gap: 10 }}>
      <div className="scanbar">
        <div className="input-wrap target">
          <Radar />
          <input className="input mono" spellCheck={false} value={targets} disabled={scan.running}
            placeholder="192.168.1.0/24, 10.0.0.1-50, printer.local"
            onChange={(e) => setTargets(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter" && !bad && !scan.running) void startScan(); }} />
        </div>
        <Popover align="left" button={(_, toggle) => <button className="btn" onClick={toggle} disabled={scan.running} title="Pick a network of this computer"><Share2 />Networks<ChevronDown /></button>}>
          {(close) => nets.length === 0 ? <button disabled>No network found</button> : nets.map((i) => (
            <button key={i.index} onClick={() => { setTargets(i.cidr); close(); }}>
              <span className="grow"><span className="mono">{i.cidr}</span><br /><span className="faint">{i.name} · {i.hosts} hosts</span></span>
              {i.primary && <span className="badge accent">Default</span>}
            </button>
          ))}
        </Popover>
        <Seg<Profile> value={(settings.profile as Profile) || "balanced"} onChange={setProfile} options={[
          { id: "quick", label: "Quick", title: "Find devices, names and operating systems. No port scan." },
          { id: "balanced", label: "Balanced", title: "Plus the ports that tell the most, with service detection." },
          { id: "deep", label: "Deep", title: "Plus every well-known service port." },
          { id: "custom", label: "Custom", title: "Your own options." },
        ]} />
        <Popover className="popover" button={(_, toggle) => <button className="btn icon" onClick={toggle} title="Scan options"><SlidersHorizontal /></button>}>
          {() => (
            <div className="col" style={{ width: 330, gap: 12 }}>
              <div className="card-title" style={{ margin: 0 }}>Find devices with</div>
              <Switch on={opts.arp} onChange={(v) => setOpt({ arp: v })} label="ARP" hint="Finds everything on the local segment, even silent phones" />
              <Switch on={opts.ping} onChange={(v) => setOpt({ ping: v })} label="Ping (ICMP)" hint="Measures latency and the TTL used for OS detection" />
              <Switch on={opts.tcpProbe} onChange={(v) => setOpt({ tcpProbe: v })} label="TCP probe" hint="For routed networks where hosts drop pings" />
              <div className="card-title" style={{ margin: "4px 0 0" }}>Learn about each device</div>
              <Switch on={opts.resolveNames} onChange={(v) => setOpt({ resolveNames: v })} label="Names" hint="DNS, NetBIOS and mDNS" />
              <Switch on={opts.discovery} onChange={(v) => setOpt({ discovery: v })} label="Service discovery" hint="Bonjour and UPnP announcements" />
              <Switch on={opts.osDetect} onChange={(v) => setOpt({ osDetect: v })} label="OS detection" />
              <Switch on={opts.banners} onChange={(v) => setOpt({ banners: v })} label="Service and version detection" hint="Reads banners, HTTP titles and TLS certificates" />
              <label className="field">
                <span>Ports</span>
                <select className="select" value={opts.portPreset} onChange={(e) => setOpt({ portPreset: e.target.value })}>
                  {presets.map((p) => <option key={p.id} value={p.id}>{p.label}{p.count ? ` (${p.count})` : ""} — {p.description}</option>)}
                </select>
              </label>
              {opts.portPreset === "custom" && (
                <input className="input mono" placeholder="22,80,443,8000-8100" value={opts.customPorts} onChange={(e) => setOpt({ customPorts: e.target.value })} />
              )}
              <div className="row">
                <label className="field grow"><span>Timeout (ms)</span>
                  <input className="input" type="number" min={100} max={10000} step={100} value={opts.timeoutMs} onChange={(e) => setOpt({ timeoutMs: Number(e.target.value) })} />
                </label>
                <label className="field grow"><span>Hosts at once</span>
                  <input className="input" type="number" min={1} max={1024} value={opts.concurrency} onChange={(e) => setOpt({ concurrency: Number(e.target.value) })} />
                </label>
                <label className="field grow"><span>Ports at once</span>
                  <input className="input" type="number" min={1} max={1000} value={opts.portConcurrency} onChange={(e) => setOpt({ portConcurrency: Number(e.target.value) })} />
                </label>
              </div>
            </div>
          )}
        </Popover>
        {scan.running ? (
          <button className="btn danger" onClick={stopScan} disabled={scan.stopping} style={{ minWidth: 96 }}><Square />{scan.stopping ? "Stopping" : "Stop"}</button>
        ) : (
          <button className="btn primary" onClick={() => void startScan()} disabled={bad} style={{ minWidth: 96 }}><Play />Scan</button>
        )}
      </div>
      {scan.running ? (
        <div className="col" style={{ gap: 6 }}>
          <div className="progress"><i style={{ width: `${pct}%` }} /></div>
          <div className="scan-status">
            <span>Addresses <b>{scan.scanned}/{scan.total}</b></span>
            <span>Found <b>{scan.alive}</b></span>
            <span>Profiled <b>{scan.profiled}/{scan.alive}</b></span>
            <span className="grow ellipsis">{scan.log.at(-1)}</span>
          </div>
        </div>
      ) : (
        <div className="scan-status">
          {info?.error ? <span style={{ color: "var(--danger)" }}>{info.error}</span>
            : info ? <span><b>{info.count.toLocaleString()}</b> address{info.count === 1 ? "" : "es"}{info.count > 1 && info.first !== "0.0.0.0" ? <> · <span className="mono">{info.first} – {info.last}</span></> : null}</span>
            : <span>Enter a network to scan</span>}
          {scan.summary && <span>Last scan {ago(scan.summary.startedAt)}{scan.summary.canceled ? " (stopped early)" : ""}</span>}
        </div>
      )}
    </div>
  );
}

/** The devices around their gateway, on rings. */
function NetworkMap({ rows, selected, onSelect }: { rows: Row[]; selected: string | null; onSelect(ip: string): void }) {
  const hub = rows.find((r) => r.host.isGateway) ?? rows.find((r) => r.host.isSelf);
  const rest = rows.filter((r) => r !== hub);
  // Rings hold more the farther out they are.
  const rings: Row[][] = [];
  let i = 0;
  for (let ring = 0; i < rest.length; ring++) {
    const cap = 8 + ring * 8;
    rings.push(rest.slice(i, i + cap));
    i += cap;
  }
  const maxR = 44;
  const pos = (ring: number, idx: number, count: number) => {
    const r = rings.length === 1 ? 30 : 16 + ((maxR - 16) * ring) / Math.max(rings.length - 1, 1);
    const a = (idx / count) * Math.PI * 2 - Math.PI / 2 + ring * 0.35;
    return { x: 50 + r * Math.cos(a) * 1.05, y: 50 + r * Math.sin(a), r };
  };
  return (
    <div className="map">
      <svg className="links" viewBox="0 0 100 100" preserveAspectRatio="none">
        {rings.map((ring, ri) => ring.map((row, idx) => {
          const p = pos(ri, idx, ring.length);
          return <line key={row.host.ip} x1="50" y1="50" x2={p.x} y2={p.y} vectorEffect="non-scaling-stroke" opacity={row.offline ? 0.3 : 1} />;
        }))}
      </svg>
      {hub && <MapNode row={hub} x={50} y={50} hub selected={hub.host.ip === selected} onSelect={onSelect} />}
      {rings.map((ring, ri) => ring.map((row, idx) => {
        const p = pos(ri, idx, ring.length);
        return <MapNode key={row.host.ip} row={row} x={p.x} y={p.y} selected={row.host.ip === selected} onSelect={onSelect} />;
      }))}
    </div>
  );
}

function MapNode({ row, x, y, hub, selected, onSelect }: { row: Row; x: number; y: number; hub?: boolean; selected: boolean; onSelect(ip: string): void }) {
  const meta = typeOf(row.host, row.device);
  const name = nameOf(row.host, row.device);
  return (
    <div className={`node ${hub ? "hub" : ""} ${selected ? "sel" : ""}`} style={{ left: `${x}%`, top: `${y}%`, opacity: row.offline ? 0.45 : 1 }} onClick={() => onSelect(row.host.ip)} title={`${name} · ${row.host.ip}`}>
      <TypeIcon meta={meta} size={hub ? 48 : 36} os={hub ? undefined : row.host.os} />
      <span className="nm ellipsis">{name === row.host.ip ? meta.label : name}</span>
      <span className="ip">{row.host.ip}</span>
    </div>
  );
}

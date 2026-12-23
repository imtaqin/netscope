import { Activity, Copy, ExternalLink, FolderOpen, Globe, Lock, MonitorUp, Power, Route, ScanSearch, ShieldCheck, Star, Terminal, Trash2, X } from "lucide-react";
import { useEffect, useState } from "react";
import { ago, copy, dateTime, deviceTypes, isWebPort, latency, nameOf, osColors, TypeIcon, typeOf, webURL } from "../lib";
import { OSLogo } from "../os";
import { System, Tools } from "../mygo";
import { errorText, useApp } from "../store";
import type { Row } from "./Devices";

type Tab = "overview" | "ports" | "fingerprint" | "notes";

export function DeviceDrawer({ row, onClose }: { row: Row; onClose(): void }) {
  const { host: h, device: d } = row;
  const { updateDevice, forgetDevice, openTool, toast } = useApp();
  const [tab, setTab] = useState<Tab>("overview");
  const [name, setName] = useState(d?.customName ?? "");
  const [notes, setNotes] = useState(d?.notes ?? "");
  const meta = typeOf(h, d);

  useEffect(() => { setName(d?.customName ?? ""); setNotes(d?.notes ?? ""); }, [h.key, d?.customName, d?.notes]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => { if (e.key === "Escape" && !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)) onClose(); };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [onClose]);

  const run = (p: Promise<unknown>) => { p.catch((err) => toast(errorText(err), { error: true })); };
  const copyText = async (text: string, what: string) => { if (await copy(text)) toast(`${what} copied`); };
  const has = (port: number) => h.ports.some((p) => p.port === port);
  const web = h.ports.find((p) => isWebPort(p.port, p.service));

  return (
    <aside className="drawer">
      <div className="drawer-head">
        <div className="row" style={{ alignItems: "flex-start" }}>
          <TypeIcon meta={meta} size={40} os={h.os} />
          <div className="grow">
            <div style={{ fontSize: 16, fontWeight: 600 }} className="ellipsis">{nameOf(h, d)}</div>
            <div className="row wrap" style={{ gap: 6, marginTop: 3 }}>
              <span className="mono muted">{h.ip}</span>
              {row.offline ? <span className="badge">Offline</span> : <span className="badge accent">Online</span>}
              {h.isSelf && <span className="badge info">This PC</span>}
              {h.isGateway && <span className="badge">Gateway</span>}
              {h.isNew && <span className="badge accent">New</span>}
            </div>
          </div>
          {d && (
            <button className="btn ghost icon" title={d.favorite ? "Remove from favorites" : "Add to favorites"} onClick={() => void updateDevice(d.key, { favorite: !d.favorite })}>
              <Star style={d.favorite ? { color: "var(--warn)", fill: "currentColor" } : undefined} />
            </button>
          )}
          <button className="btn ghost icon" onClick={onClose} title="Close"><X /></button>
        </div>
        <div className="actions">
          <button className="btn sm" onClick={() => openTool("ping", h.ip)}><Activity />Ping</button>
          <button className="btn sm" onClick={() => openTool("trace", h.ip)}><Route />Trace</button>
          <button className="btn sm" onClick={() => openTool("ports", h.ip)}><ScanSearch />Port scan</button>
          {web && <button className="btn sm" onClick={() => run(System.openURL(webURL(h.ip, web.port, web.service, !!web.tls)))}><Globe />Open web</button>}
          {has(3389) && <button className="btn sm" onClick={() => run(System.openRDP(h.ip))}><MonitorUp />RDP</button>}
          {has(22) && <button className="btn sm" onClick={() => run(System.openSSH(h.ip, ""))}><Terminal />SSH</button>}
          {(has(445) || has(139)) && <button className="btn sm" onClick={() => run(System.openShare(h.ip))}><FolderOpen />Shares</button>}
          {h.mac && !h.isSelf && (
            <button className="btn sm" title="Send a Wake-on-LAN packet" onClick={() => run(Tools.wakeOnLAN(h.mac).then((n) => toast(`Wake-up packet sent (${n} broadcasts)`)))}><Power />Wake</button>
          )}
        </div>
      </div>
      <div className="tabs">
        {(["overview", "ports", "fingerprint", "notes"] as Tab[]).map((t) => (
          <button key={t} className={tab === t ? "on" : ""} onClick={() => setTab(t)}>
            {t === "ports" ? `Ports (${h.ports.length})` : t === "fingerprint" ? "Fingerprint" : t[0]!.toUpperCase() + t.slice(1)}
          </button>
        ))}
      </div>
      <div className="drawer-body">
        {tab === "overview" && (
          <>
            <div className="section">
              <h4>Identity</h4>
              <dl className="kv">
                <dt>IP address</dt><dd><span className="mono">{h.ip}</span> <CopyBtn onClick={() => void copyText(h.ip, "Address")} /></dd>
                <dt>MAC address</dt><dd>{h.mac ? <><span className="mono">{h.mac}</span> <CopyBtn onClick={() => void copyText(h.mac, "MAC address")} /></> : <span className="faint">Not on this segment</span>}
                  {h.randomMac && <div className="faint">Private (randomized) address</div>}</dd>
                <dt>Vendor</dt><dd>{h.vendor || <span className="faint">Unknown</span>}</dd>
                <dt>Type</dt><dd>{meta.label}</dd>
                {h.model && <><dt>Model</dt><dd>{h.model}</dd></>}
                <dt>Operating system</dt><dd>
                  <span className="row" style={{ gap: 6 }}><OSLogo os={h.os} size={15} />{h.os.name}{h.os.version ? ` (${h.os.version})` : ""}</span>
                  {h.os.confidence > 0 && <div className="faint">{h.os.confidence}% confidence</div>}
                </dd>
              </dl>
            </div>
            <div className="section">
              <h4>Names</h4>
              {h.names.length === 0 ? <span className="faint">This device gave no name.</span> : (
                <dl className="kv">
                  {h.names.map((n, i) => <span key={i} style={{ display: "contents" }}><dt>{sourceLabel[n.source] ?? n.source}</dt><dd>{n.name}</dd></span>)}
                </dl>
              )}
            </div>
            <div className="section">
              <h4>Connection</h4>
              <dl className="kv">
                <dt>Latency</dt><dd className="mono">{latency(h.latencyMs)}</dd>
                {h.ttl > 0 && <><dt>TTL</dt><dd className="mono">{h.ttl}</dd></>}
                <dt>Found by</dt><dd>{h.methods.length ? h.methods.map((m) => <span key={m} className="badge" style={{ marginRight: 4 }}>{m.toUpperCase()}</span>) : "—"}</dd>
                <dt>First seen</dt><dd>{dateTime(d?.firstSeen || h.firstSeen)}</dd>
                <dt>Last seen</dt><dd>{d ? `${ago(d.lastSeen)} · seen ${d.seen} time${d.seen === 1 ? "" : "s"}` : "—"}</dd>
              </dl>
            </div>
            {h.netbios && (
              <div className="section">
                <h4>NetBIOS</h4>
                <dl className="kv">
                  <dt>Computer</dt><dd>{h.netbios.name}</dd>
                  {h.netbios.workgroup && <><dt>Workgroup</dt><dd>{h.netbios.workgroup}</dd></>}
                  <dt>File sharing</dt><dd>{h.netbios.fileServer ? "Yes" : "No"}</dd>
                </dl>
              </div>
            )}
            {h.smb && (
              <div className="section">
                <h4>SMB</h4>
                <dl className="kv">
                  <dt>Dialect</dt><dd>SMB {h.smb.dialect}</dd>
                  <dt>Signing</dt><dd>{h.smb.signingRequired ? "Required" : <span style={{ color: "var(--warn)" }}>Not required</span>}</dd>
                  {h.smb.computerName && <><dt>Computer</dt><dd>{h.smb.computerName}</dd></>}
                  {h.smb.domain && <><dt>Domain</dt><dd>{h.smb.domain}</dd></>}
                  {h.smb.dnsName && <><dt>DNS name</dt><dd>{h.smb.dnsName}</dd></>}
                  {h.smb.osVersion && <><dt>Version</dt><dd>{h.smb.osName || "Unknown"} <span className="mono faint">{h.smb.osVersion}</span></dd></>}
                </dl>
              </div>
            )}
            {h.upnp && (
              <div className="section">
                <h4>UPnP</h4>
                <dl className="kv">
                  {h.upnp.friendlyName && <><dt>Name</dt><dd>{h.upnp.friendlyName}</dd></>}
                  {h.upnp.manufacturer && <><dt>Manufacturer</dt><dd>{h.upnp.manufacturer}</dd></>}
                  {(h.upnp.modelName || h.upnp.modelNumber) && <><dt>Model</dt><dd>{h.upnp.modelName} {h.upnp.modelNumber}</dd></>}
                  {h.upnp.server && <><dt>Server</dt><dd className="mono">{h.upnp.server}</dd></>}
                  {h.upnp.deviceType && <><dt>Device type</dt><dd className="mono">{h.upnp.deviceType.replace("urn:schemas-upnp-org:device:", "")}</dd></>}
                </dl>
              </div>
            )}
            {h.services.length > 0 && (
              <div className="section">
                <h4>Bonjour services</h4>
                {h.services.map((s, i) => (
                  <div key={i} className="portrow">
                    <div className="row"><span className="mono" style={{ color: "var(--accent)" }}>{s.type}</span>{s.port > 0 && <span className="badge">:{s.port}</span>}</div>
                    <div className="muted">{s.instance}</div>
                  </div>
                ))}
              </div>
            )}
          </>
        )}

        {tab === "ports" && (
          h.ports.length === 0 ? (
            <div className="empty" style={{ padding: "30px 0" }}>
              <ScanSearch />
              <h3>No open ports found</h3>
              <p>The scan checked only the ports of its profile. Run a full port scan to look closer.</p>
              <button className="btn" onClick={() => openTool("ports", h.ip)}><ScanSearch />Scan this device's ports</button>
            </div>
          ) : (
            <div>
              {h.ports.map((p) => (
                <div key={p.port} className="portrow">
                  <div className="row">
                    <span className="portnum">{p.port}<span className="faint">/{p.proto}</span></span>
                    <span className="grow" style={{ fontWeight: 550 }}>{p.service || "unknown"}</span>
                    {p.tls && <span className="badge accent"><Lock size={11} />{p.tls.version}</span>}
                    {isWebPort(p.port, p.service) && (
                      <button className="btn ghost icon sm" title="Open in browser" onClick={() => run(System.openURL(webURL(h.ip, p.port, p.service, !!p.tls)))}><ExternalLink /></button>
                    )}
                  </div>
                  {(p.product || p.version) && <div>{p.product} <span className="muted">{p.version}</span></div>}
                  {p.http && (
                    <div className="muted">
                      {p.http.status > 0 && <span className="badge" style={{ marginRight: 6 }}>HTTP {p.http.status}</span>}
                      {p.http.title && <span className="selectable">“{p.http.title}”</span>}
                      {p.http.auth && <div>Sign-in: <span className="mono">{p.http.auth}</span></div>}
                    </div>
                  )}
                  {p.tls?.subject && (
                    <div className="muted">
                      Certificate for <span className="selectable">{p.tls.subject}</span>
                      {p.tls.selfSigned ? <span className="badge warn" style={{ marginLeft: 6 }}>Self-signed</span> : p.tls.issuer ? ` · by ${p.tls.issuer}` : ""}
                      {p.tls.expired ? <span className="badge danger" style={{ marginLeft: 6 }}>Expired</span> : <span className="faint"> · {p.tls.daysLeft} days left</span>}
                    </div>
                  )}
                  {p.banner && !p.http && <div className="mono faint selectable" style={{ overflowWrap: "anywhere" }}>{p.banner}</div>}
                </div>
              ))}
            </div>
          )
        )}

        {tab === "fingerprint" && (
          <>
            <div className="section">
              <h4>Verdict</h4>
              <div className="row" style={{ gap: 10 }}>
                <ShieldCheck size={18} style={{ color: "var(--accent)" }} />
                <div className="grow">
                  <div className="row" style={{ fontWeight: 600, gap: 8 }}><OSLogo os={h.os} size={18} />{h.os.name}</div>
                  <div className="progress" style={{ marginTop: 6 }}><i style={{ width: `${h.os.confidence}%` }} /></div>
                </div>
                <span className="mono">{h.os.confidence}%</span>
              </div>
              <p className="muted" style={{ margin: "10px 0 0" }}>
                Worked out from what the device shows of itself: no raw packets, so no administrator rights are needed. Each line below added to the score.
              </p>
            </div>
            <div className="section">
              <h4>Evidence</h4>
              {h.os.evidence.length === 0 ? <span className="faint">Nothing told this device's system apart. A scan with ports and service detection finds more.</span> : h.os.evidence.map((e, i) => (
                <div key={i} className="evidence">
                  <span className="src">{e.source}</span>
                  <span className="selectable">{e.detail}</span>
                  <span className="w">+{e.weight}</span>
                </div>
              ))}
            </div>
          </>
        )}

        {tab === "notes" && (
          d ? (
            <>
              <label className="field"><span>Name</span>
                <input className="input" value={name} placeholder={h.hostname || "Give this device a name"} onChange={(e) => setName(e.target.value)}
                  onBlur={() => name !== d.customName && void updateDevice(d.key, { customName: name })}
                  onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }} />
              </label>
              <label className="field"><span>Type</span>
                <select className="select" value={d.customType} onChange={(e) => void updateDevice(d.key, { customType: e.target.value })}>
                  <option value="">Detected: {(deviceTypes[h.deviceType] ?? deviceTypes.unknown!).label}</option>
                  {Object.entries(deviceTypes).filter(([id]) => id !== "unknown").map(([id, m]) => <option key={id} value={id}>{m.label}</option>)}
                </select>
              </label>
              <label className="field"><span>Notes</span>
                <textarea className="textarea" rows={5} value={notes} placeholder="Where it is, who owns it, what it is for…" onChange={(e) => setNotes(e.target.value)}
                  onBlur={() => notes !== d.notes && void updateDevice(d.key, { notes })} />
              </label>
              <label className="row" style={{ cursor: "pointer" }}>
                <input type="checkbox" checked={d.trusted} onChange={(e) => void updateDevice(d.key, { trusted: e.target.checked })} />
                <span>I know this device<div className="faint">Marks it as trusted in your inventory.</div></span>
              </label>
              <div>
                <button className="btn danger sm" onClick={() => { void forgetDevice(d.key); onClose(); }}><Trash2 />Forget this device</button>
                <div className="faint" style={{ marginTop: 6 }}>Removes its name, notes and history. It shows as new if it is seen again.</div>
              </div>
            </>
          ) : <span className="faint">This device is added to your inventory when the scan ends. Then you can name it and add notes.</span>
        )}
      </div>
    </aside>
  );
}

const sourceLabel: Record<string, string> = { dns: "DNS", netbios: "NetBIOS", mdns: "mDNS", upnp: "UPnP", smb: "SMB", self: "This PC" };

function CopyBtn({ onClick }: { onClick(): void }) {
  return <button className="btn ghost icon sm" style={{ verticalAlign: "middle", height: 20, width: 20 }} onClick={onClick} title="Copy"><Copy style={{ width: 12, height: 12 }} /></button>;
}

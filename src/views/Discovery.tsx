import { Compass, Loader2, RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";
import { Empty } from "../lib";
import { Tools, type Discovered } from "../mygo";
import { errorText, useApp } from "../store";

/** Devices that announce themselves over Bonjour (mDNS) and UPnP. */
export function Discovery() {
  const toast = useApp((s) => s.toast);
  const [list, setList] = useState<Discovered[] | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    try { setList(await Tools.discover()); } catch (err) { toast(errorText(err), { error: true }); } finally { setBusy(false); }
  };
  useEffect(() => { void run(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const services = list?.reduce((n, d) => n + d.services.length, 0) ?? 0;
  return (
    <div className="page">
      <div className="page-head">
        <div className="grow">
          <h1>Discovery</h1>
          <p>Devices that announce themselves with Bonjour (mDNS) and UPnP: TVs, speakers, printers, smart home gear.</p>
        </div>
        <button className="btn" onClick={() => void run()} disabled={busy}>{busy ? <Loader2 className="spin" /> : <RefreshCw />}{busy ? "Listening…" : "Browse again"}</button>
      </div>
      {list && list.length > 0 && <div className="muted">{list.length} device{list.length === 1 ? "" : "s"} · {services} Bonjour service{services === 1 ? "" : "s"}</div>}
      {!list ? (
        <div className="card"><Empty icon={Compass} title="Listening for announcements…">This takes about five seconds.</Empty></div>
      ) : list.length === 0 ? (
        <div className="card"><Empty icon={Compass} title="Nothing announced itself">No device answered mDNS or UPnP queries on this network. Some networks block multicast between devices.</Empty></div>
      ) : (
        <div className="col" style={{ gap: 10 }}>
          {list.map((d) => (
            <div key={d.ip} className="card card-pad col" style={{ gap: 10 }}>
              <div className="row">
                <b>{d.hostname || d.upnp?.friendlyName || d.ip}</b>
                <span className="mono muted">{d.ip}</span>
                {d.upnp && <span className="badge info">UPnP</span>}
                {d.services.length > 0 && <span className="badge accent">Bonjour · {d.services.length}</span>}
              </div>
              {d.upnp && (d.upnp.manufacturer || d.upnp.modelName || d.upnp.server) && (
                <dl className="kv">
                  {(d.upnp.manufacturer || d.upnp.modelName) && <><dt>Model</dt><dd>{d.upnp.manufacturer} {d.upnp.modelName} {d.upnp.modelNumber}</dd></>}
                  {d.upnp.deviceType && <><dt>Device type</dt><dd className="mono">{d.upnp.deviceType.replace("urn:schemas-upnp-org:device:", "")}</dd></>}
                  {d.upnp.server && <><dt>Server</dt><dd className="mono">{d.upnp.server}</dd></>}
                </dl>
              )}
              {d.services.length > 0 && (
                <table className="grid">
                  <tbody>{d.services.map((s, i) => (
                    <tr key={i} style={{ cursor: "default" }}>
                      <td className="mono" style={{ color: "var(--accent)", width: 220 }}>{s.type}</td>
                      <td className="selectable">{s.instance}</td>
                      <td className="mono muted" style={{ width: 70 }}>{s.port > 0 ? `:${s.port}` : ""}</td>
                      <td className="mono faint selectable" style={{ maxWidth: 360, overflowWrap: "anywhere" }}>{Object.entries(s.txt ?? {}).slice(0, 6).map(([k, v]) => `${k}=${v}`).join("  ")}</td>
                    </tr>
                  ))}</tbody>
                </table>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

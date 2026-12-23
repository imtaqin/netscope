import { Cable, Eye, Globe, Loader2, RefreshCw, Wifi, Workflow } from "lucide-react";
import { useState } from "react";
import { Tools } from "../mygo";
import { errorText, useApp } from "../store";

/** This computer's network adapters and its address on the internet. */
export function NetworkPage() {
  const { interfaces, refreshInterfaces, setTargets, go } = useApp();
  const [publicIP, setPublicIP] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const reveal = async () => {
    setBusy(true); setError("");
    try { setPublicIP(await Tools.publicIP()); } catch (err) { setError(errorText(err)); } finally { setBusy(false); }
  };
  const shown = interfaces.filter((i) => i.type !== "loopback" && (i.up || i.ip));
  return (
    <div className="page">
      <div className="page-head">
        <div className="grow"><h1>Network</h1><p>The adapters of this computer and how they are set up.</p></div>
        <button className="btn" onClick={() => void refreshInterfaces()}><RefreshCw />Refresh</button>
      </div>
      <div className="card card-pad row">
        <Globe size={18} className="muted" />
        <div className="grow">
          <div className="card-title" style={{ margin: 0 }}>Public address</div>
          {publicIP ? <span className="mono selectable" style={{ fontSize: 15 }}>{publicIP}</span>
            : error ? <span style={{ color: "var(--danger)" }}>{error}</span>
            : <span className="muted">Asks a public service (api.ipify.org) which address your network uses on the internet.</span>}
        </div>
        <button className="btn" onClick={() => void reveal()} disabled={busy}>{busy ? <Loader2 className="spin" /> : <Eye />}{publicIP ? "Check again" : "Show"}</button>
      </div>
      {shown.map((i) => {
        const Icon = i.type === "wifi" ? Wifi : i.type === "virtual" ? Workflow : Cable;
        return (
          <div key={i.index} className="card card-pad col" style={{ gap: 12, opacity: i.up ? 1 : 0.55 }}>
            <div className="row">
              <span className="dev-ico" style={{ color: i.primary ? "var(--accent)" : "var(--muted)" }}><Icon /></span>
              <div className="grow">
                <div style={{ fontWeight: 600 }}>{i.name}</div>
                <div className="muted ellipsis">{i.description}</div>
              </div>
              {i.primary && <span className="badge accent">Default route</span>}
              <span className="badge">{i.up ? "Connected" : "Disconnected"}</span>
              {i.cidr && i.prefix < 32 && i.up && <button className="btn sm" onClick={() => { setTargets(i.cidr); go("devices"); }}>Scan {i.cidr}</button>}
            </div>
            <dl className="kv" style={{ gridTemplateColumns: "130px 1fr 130px 1fr" }}>
              <dt>IPv4 address</dt><dd className="mono">{i.ip ? `${i.ip}/${i.prefix}` : "—"}</dd>
              <dt>Gateway</dt><dd className="mono">{i.gateway || "—"}</dd>
              <dt>Netmask</dt><dd className="mono">{i.netmask || "—"}</dd>
              <dt>DNS servers</dt><dd className="mono">{i.dns.length ? i.dns.join(", ") : "—"}</dd>
              <dt>MAC address</dt><dd className="mono">{i.mac || "—"}</dd>
              <dt>DHCP server</dt><dd className="mono">{i.dhcpServer || "—"}</dd>
              <dt>Adapter</dt><dd>{i.vendor || "—"}</dd>
              <dt>Link</dt><dd>{i.speedMbps > 0 ? `${i.speedMbps >= 1000 ? `${i.speedMbps / 1000} Gbps` : `${i.speedMbps} Mbps`}` : "—"} · MTU {i.mtu}</dd>
              {i.ipv6.length > 0 && <><dt>IPv6</dt><dd className="mono" style={{ gridColumn: "span 3" }}>{i.ipv6.join(", ")}</dd></>}
            </dl>
          </div>
        );
      })}
    </div>
  );
}

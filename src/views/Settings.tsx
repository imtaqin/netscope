import { FolderOpen, Trash2 } from "lucide-react";
import { Seg, Switch } from "../lib";
import { Library, System } from "../mygo";
import { errorText, useApp } from "../store";

export function SettingsPage() {
  const { settings, saveSettings, info, refreshLibrary, toast, devices, history } = useApp();
  if (!settings) return null;
  const wipe = async (what: "history" | "devices") => {
    try {
      await (what === "history" ? Library.clearHistory() : Library.clearDevices());
      await refreshLibrary();
      toast(what === "history" ? "Scan history cleared" : "Device inventory cleared");
    } catch (err) { toast(errorText(err), { error: true }); }
  };
  return (
    <div className="page" style={{ maxWidth: 760 }}>
      <div className="page-head"><div><h1>Settings</h1></div></div>

      <div className="card card-pad col" style={{ gap: 14 }}>
        <h4 className="card-title" style={{ margin: 0 }}>Appearance</h4>
        <div className="row"><span className="grow">Theme</span>
          <Seg value={settings.theme} onChange={(v) => void saveSettings({ theme: v })} options={[{ id: "dark", label: "Dark" }, { id: "light", label: "Light" }, { id: "system", label: "System" }]} />
        </div>
      </div>

      <div className="card card-pad col" style={{ gap: 14 }}>
        <h4 className="card-title" style={{ margin: 0 }}>Monitoring</h4>
        <div className="row"><span className="grow">Scan again automatically<div className="faint">Repeats the current scan while the app is open.</div></span>
          <select className="select" value={settings.autoRescanMinutes} onChange={(e) => void saveSettings({ autoRescanMinutes: Number(e.target.value) })}>
            <option value={0}>Off</option><option value={5}>Every 5 minutes</option><option value={15}>Every 15 minutes</option><option value={30}>Every 30 minutes</option><option value={60}>Every hour</option>
          </select>
        </div>
        <Switch on={settings.notifyNewDevices} onChange={(v) => void saveSettings({ notifyNewDevices: v })} label="Notify me about new devices" hint="A desktop notification when a scan finds a device never seen before" />
        <Switch on={settings.notifyScanDone} onChange={(v) => void saveSettings({ notifyScanDone: v })} label="Notify me when a scan finishes" hint="Only while the app is in the background" />
      </div>

      <div className="card card-pad col" style={{ gap: 14 }}>
        <h4 className="card-title" style={{ margin: 0 }}>Data</h4>
        <div className="row"><span className="grow">Scans to keep<div className="faint">Older scans are deleted.</div></span>
          <select className="select" value={settings.keepScans} onChange={(e) => void saveSettings({ keepScans: Number(e.target.value) })}>
            <option value={10}>10</option><option value={40}>40</option><option value={100}>100</option><option value={500}>500</option>
          </select>
        </div>
        <div className="row"><span className="grow">Scan history<div className="faint">{history.length} saved scan{history.length === 1 ? "" : "s"}</div></span>
          <button className="btn danger sm" disabled={history.length === 0} onClick={() => void wipe("history")}><Trash2 />Clear history</button>
        </div>
        <div className="row"><span className="grow">Device inventory<div className="faint">{Object.keys(devices).length} devices, with the names and notes you gave them</div></span>
          <button className="btn danger sm" disabled={Object.keys(devices).length === 0} onClick={() => void wipe("devices")}><Trash2 />Clear inventory</button>
        </div>
        <div className="row"><span className="grow ellipsis">Data folder<div className="faint mono ellipsis">{info?.dataDir}</div></span>
          <button className="btn sm" onClick={() => void System.openDataDir().catch((e) => toast(errorText(e), { error: true }))}><FolderOpen />Open</button>
        </div>
      </div>

      <div className="card card-pad col" style={{ gap: 8 }}>
        <h4 className="card-title" style={{ margin: 0 }}>About</h4>
        <dl className="kv">
          <dt>NetScope</dt><dd>{info?.version}</dd>
          <dt>This computer</dt><dd>{info?.hostname} · {info?.os}/{info?.arch}</dd>
          <dt>Runtime</dt><dd className="mono">{info?.goVersion}</dd>
        </dl>
        <p className="muted" style={{ margin: 0 }}>Scan only networks you own or are allowed to test.</p>
      </div>
    </div>
  );
}

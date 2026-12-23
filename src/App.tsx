import { Clock, Compass, FolderOpen, LayoutGrid, Loader2, Network, Radar, ScanSearch, Settings as SettingsIcon, Wrench, X } from "lucide-react";
import { useEffect } from "react";
import { System } from "./mygo";
import { resolveTheme, useApp, type Page } from "./store";
import { Devices } from "./views/Devices";
import { Discovery } from "./views/Discovery";
import { History } from "./views/History";
import { NetworkPage } from "./views/Network";
import { PortScanner } from "./views/PortScanner";
import { SettingsPage } from "./views/Settings";
import { ToolsPage } from "./views/Tools";

const nav: { id: Page; label: string; icon: typeof Radar; group?: string }[] = [
  { id: "devices", label: "Devices", icon: LayoutGrid, group: "Scan" },
  { id: "ports", label: "Port scanner", icon: ScanSearch },
  { id: "discovery", label: "Discovery", icon: Compass },
  { id: "tools", label: "Tools", icon: Wrench, group: "Toolbox" },
  { id: "network", label: "Network", icon: Network },
  { id: "history", label: "History", icon: Clock, group: "Library" },
  { id: "settings", label: "Settings", icon: SettingsIcon },
];

export function App() {
  const { ready, page, go, scan, hosts, history, info, interfaces, settings, toasts, dismiss } = useApp();
  const init = useApp((s) => s.init);

  useEffect(() => { void init(); }, [init]);

  // Follow the desktop's appearance while the theme is "system".
  useEffect(() => {
    if (settings?.theme !== "system") return;
    const mq = matchMedia("(prefers-color-scheme: light)");
    const apply = () => { document.documentElement.dataset.theme = resolveTheme("system"); };
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [settings?.theme]);

  // Scan again on a schedule, when asked to.
  const every = settings?.autoRescanMinutes ?? 0;
  useEffect(() => {
    if (every <= 0) return;
    const t = setInterval(() => {
      const s = useApp.getState();
      if (!s.scan.running && !s.scan.viewing && s.targets.trim()) void s.startScan();
    }, every * 60_000);
    return () => clearInterval(t);
  }, [every]);

  const primary = interfaces.find((i) => i.primary);
  const online = Object.keys(hosts).length;

  return (
    <div className="app">
      <header className="titlebar">
        <div className="brand">
          <Radar className="brand-mark" />
          NetScope
        </div>
        <div className="status">
          {scan.running ? (
            <>
              <Loader2 className="spin" size={13} />
              {scan.phase === "profiling" ? "Profiling devices" : "Finding devices"} · {scan.alive} found
            </>
          ) : primary ? (
            <>
              <span className="dot on" />
              {primary.name} · <span className="mono">{primary.ip}</span>
            </>
          ) : (
            <>
              <span className="dot" />
              No network
            </>
          )}
        </div>
      </header>
      <div className="body">
        <nav className="sidebar">
          {nav.map((n) => (
            <div key={n.id}>
              {n.group && <div className="nav-label">{n.group}</div>}
              <button className={`nav-item ${page === n.id ? "active" : ""}`} onClick={() => go(n.id)}>
                <n.icon />
                {n.label}
                {n.id === "devices" && online > 0 && <span className="count">{online}</span>}
                {n.id === "history" && history.length > 0 && <span className="count">{history.length}</span>}
              </button>
            </div>
          ))}
          <div className="sidebar-foot">
            <span className="ellipsis">{info?.hostname ?? "…"}</span>
            <span className="faint">NetScope {info?.version ?? ""}</span>
          </div>
        </nav>
        <main className="main">
          {!ready ? (
            <div className="page"><div className="empty"><Loader2 className="spin" /></div></div>
          ) : (
            <>
              {/* Devices stays mounted so a running scan keeps its view state. */}
              <div style={{ display: page === "devices" ? "contents" : "none" }}><Devices /></div>
              {page === "ports" && <PortScanner />}
              {page === "discovery" && <Discovery />}
              {page === "tools" && <ToolsPage />}
              {page === "network" && <NetworkPage />}
              {page === "history" && <History />}
              {page === "settings" && <SettingsPage />}
            </>
          )}
          <div className="toasts">
            {toasts.map((t) => (
              <div key={t.id} className={`toast ${t.error ? "error" : ""}`}>
                <span className="selectable">{t.text}</span>
                {t.path && (
                  <button className="btn sm" onClick={() => void System.reveal(t.path!)}><FolderOpen />Show</button>
                )}
                <button className="btn ghost icon sm" onClick={() => dismiss(t.id)}><X /></button>
              </div>
            ))}
          </div>
        </main>
      </div>
    </div>
  );
}

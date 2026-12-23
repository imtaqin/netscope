import { Channel, isCallError } from "mygo-runtime";
import { create } from "zustand";
import {
  Library, Scanner, System,
  type AppInfo, type Device, type DevicePatch, type Host, type Interface, type PortPreset,
  type ScanEvent, type ScanOptions, type ScanSummary, type Settings,
} from "./mygo";

export type Page = "devices" | "ports" | "tools" | "discovery" | "network" | "history" | "settings";
export type Profile = "quick" | "balanced" | "deep" | "custom";

export interface Toast { id: number; text: string; error?: boolean; path?: string }

interface ScanState {
  running: boolean;
  stopping: boolean;
  phase: string;
  scanned: number;
  total: number;
  alive: number;
  profiled: number;
  log: string[];
  summary: ScanSummary | null;
  error: string;
  /** The saved scan shown instead of the latest, if any. */
  viewing: string | null;
}

interface State {
  ready: boolean;
  page: Page;
  settings: Settings | null;
  info: AppInfo | null;
  interfaces: Interface[];
  presets: PortPreset[];
  devices: Record<string, Device>;
  history: ScanSummary[];
  hosts: Record<string, Host>;
  targets: string;
  selected: string | null;
  scan: ScanState;
  /** A host handed from a device to a tool. */
  handoff: { tool: string; host: string; n: number } | null;
  toasts: Toast[];

  init(): Promise<void>;
  go(page: Page): void;
  setTargets(t: string): void;
  select(ip: string | null): void;
  saveSettings(patch: Partial<Settings>): Promise<void>;
  setProfile(p: Profile): void;
  startScan(): Promise<void>;
  stopScan(): void;
  refreshLibrary(): Promise<void>;
  refreshInterfaces(): Promise<void>;
  updateDevice(key: string, patch: Partial<DevicePatch>): Promise<void>;
  forgetDevice(key: string): Promise<void>;
  openScan(id: string): Promise<void>;
  openTool(tool: string, host: string): void;
  toast(text: string, opts?: { error?: boolean; path?: string }): void;
  dismiss(id: number): void;
}

const idleScan: ScanState = {
  running: false, stopping: false, phase: "", scanned: 0, total: 0, alive: 0, profiled: 0,
  log: [], summary: null, error: "", viewing: null,
};

/** What each profile changes of the scan options. */
export const profiles: Record<Exclude<Profile, "custom">, Partial<ScanOptions>> = {
  quick: { portPreset: "none", banners: false, osDetect: true, discovery: true, resolveNames: true },
  balanced: { portPreset: "quick", banners: true, osDetect: true, discovery: true, resolveNames: true },
  deep: { portPreset: "standard", banners: true, osDetect: true, discovery: true, resolveNames: true },
};

export function errorText(err: unknown): string {
  if (isCallError(err)) return err.message;
  if (err instanceof Error) return err.message;
  return String(err);
}

let channel: Channel<ScanEvent> | null = null;
let pending = new Map<string, Host>();
let flushQueued = false;
let toastId = 0;

export const useApp = create<State>((set, get) => {
  // Hosts arrive in bursts: apply them once per frame.
  const flush = () => {
    flushQueued = false;
    if (pending.size === 0) return;
    const hosts = { ...get().hosts };
    for (const [ip, h] of pending) hosts[ip] = h;
    pending = new Map();
    set({ hosts });
  };
  const onEvent = (ev: ScanEvent) => {
    switch (ev.type) {
      case "host":
        if (ev.host) {
          pending.set(ev.host.ip, ev.host);
          if (!flushQueued) {
            flushQueued = true;
            requestAnimationFrame(flush);
          }
        }
        break;
      case "progress":
        set((s) => ({ scan: { ...s.scan, scanned: ev.scanned, total: ev.total, alive: ev.alive, profiled: ev.profiled } }));
        break;
      case "phase":
        set((s) => ({ scan: { ...s.scan, phase: ev.phase, total: ev.total || s.scan.total } }));
        break;
      case "log":
        set((s) => ({ scan: { ...s.scan, log: [...s.scan.log.slice(-40), ev.message] } }));
        break;
    }
  };

  return {
    ready: false,
    page: "devices",
    settings: null,
    info: null,
    interfaces: [],
    presets: [],
    devices: {},
    history: [],
    hosts: {},
    targets: "",
    selected: null,
    scan: idleScan,
    handoff: null,
    toasts: [],

    async init() {
      try {
        const [settings, info, interfaces, presets] = await Promise.all([
          Library.settings(), System.info(), Scanner.interfaces(), Scanner.presets(),
        ]);
        const primary = interfaces.find((i) => i.primary) ?? interfaces.find((i) => i.up && i.cidr && i.type !== "loopback");
        set({ settings, info, interfaces, presets, targets: settings.scan.targets || primary?.cidr || "" });
        document.documentElement.dataset.theme = resolveTheme(settings.theme);
        await get().refreshLibrary();
        // Open on the last scan, so the app never starts empty.
        const last = get().history[0];
        if (last) {
          const detail = await Library.loadScan(last.id).catch(() => null);
          if (detail) set({ hosts: byIP(detail.hosts), scan: { ...idleScan, summary: detail.summary } });
        }
      } catch (err) {
        get().toast(errorText(err), { error: true });
      }
      set({ ready: true });
    },

    go: (page) => set({ page }),
    setTargets: (targets) => set({ targets }),
    select: (selected) => set({ selected }),

    async saveSettings(patch) {
      const cur = get().settings;
      if (!cur) return;
      const next = { ...cur, ...patch };
      set({ settings: next });
      document.documentElement.dataset.theme = resolveTheme(next.theme);
      try {
        await Library.saveSettings(next);
      } catch (err) {
        get().toast(errorText(err), { error: true });
      }
    },

    setProfile(p) {
      const s = get().settings;
      if (!s) return;
      const scan = p === "custom" ? s.scan : { ...s.scan, ...profiles[p] };
      void get().saveSettings({ profile: p, scan });
    },

    async startScan() {
      const { settings, targets, scan } = get();
      if (!settings || scan.running) return;
      const opts: ScanOptions = { ...settings.scan, targets: targets.trim() };
      pending = new Map();
      set({ hosts: {}, selected: null, scan: { ...idleScan, running: true, phase: "discovery" } });
      const ch = new Channel<ScanEvent>(onEvent);
      channel = ch;
      const hadHistory = get().history.length > 0;
      try {
        const detail = await Scanner.start(opts, ch);
        pending = new Map();
        set({ hosts: byIP(detail.hosts), scan: { ...get().scan, running: false, stopping: false, phase: "done", summary: detail.summary } });
        void get().saveSettings({ scan: { ...settings.scan, targets: opts.targets } });
        await get().refreshLibrary();
        const { summary } = detail;
        const cfg = get().settings;
        if (cfg?.notifyNewDevices && hadHistory && summary.newDevices > 0 && !summary.canceled) {
          const names = detail.hosts.filter((h) => h.isNew).slice(0, 3).map((h) => h.hostname || h.ip).join(", ");
          void System.notify(`${summary.newDevices} new device${summary.newDevices > 1 ? "s" : ""} on the network`, names).catch(() => {});
        } else if (cfg?.notifyScanDone && !summary.canceled && !document.hasFocus()) {
          void System.notify("Scan finished", `${summary.alive} devices online, ${summary.openPorts} open ports`).catch(() => {});
        }
      } catch (err) {
        set({ scan: { ...get().scan, running: false, stopping: false, phase: "", error: errorText(err) } });
      } finally {
        if (channel === ch) channel = null;
      }
    },

    stopScan() {
      // Closing the stream cancels the scan in Go, which still returns
      // what it found.
      if (!channel) return;
      set((s) => ({ scan: { ...s.scan, stopping: true } }));
      channel.close();
    },

    async refreshLibrary() {
      const [devices, history] = await Promise.all([Library.devices(), Library.history()]);
      set({ devices: Object.fromEntries(devices.map((d) => [d.key, d])), history });
    },

    async refreshInterfaces() {
      try {
        set({ interfaces: await Scanner.interfaces() });
      } catch (err) {
        get().toast(errorText(err), { error: true });
      }
    },

    async updateDevice(key, patch) {
      const cur = get().devices[key];
      if (!cur) {
        get().toast("This device is saved to the inventory when its scan ends.", { error: true });
        return;
      }
      const full: DevicePatch = {
        customName: cur.customName, customType: cur.customType, notes: cur.notes,
        favorite: cur.favorite, trusted: cur.trusted, ...patch,
      };
      try {
        const d = await Library.updateDevice(key, full);
        set((s) => ({ devices: { ...s.devices, [key]: d } }));
      } catch (err) {
        get().toast(errorText(err), { error: true });
      }
    },

    async forgetDevice(key) {
      try {
        await Library.forgetDevice(key);
        set((s) => {
          const devices = { ...s.devices };
          delete devices[key];
          return { devices };
        });
      } catch (err) {
        get().toast(errorText(err), { error: true });
      }
    },

    async openScan(id) {
      try {
        const detail = await Library.loadScan(id);
        const latest = get().history[0]?.id === id;
        set({
          hosts: byIP(detail.hosts), selected: null, page: "devices", targets: detail.summary.targets,
          scan: { ...idleScan, summary: detail.summary, viewing: latest ? null : id },
        });
      } catch (err) {
        get().toast(errorText(err), { error: true });
      }
    },

    openTool: (tool, host) => set((s) => ({ page: tool === "ports" ? "ports" : "tools", handoff: { tool, host, n: (s.handoff?.n ?? 0) + 1 } })),

    toast(text, opts) {
      const id = ++toastId;
      set((s) => ({ toasts: [...s.toasts.slice(-3), { id, text, ...opts }] }));
      setTimeout(() => get().dismiss(id), opts?.path ? 9000 : 5000);
    },
    dismiss: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
  };
});

function byIP(hosts: Host[]): Record<string, Host> {
  return Object.fromEntries(hosts.map((h) => [h.ip, h]));
}

export function resolveTheme(theme: string): "dark" | "light" {
  if (theme === "light" || theme === "dark") return theme;
  return matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

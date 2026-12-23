import { FamilyLogo, hasLogo } from "./os";
import {
  Box, Cctv, CircleHelp, Cpu, Gamepad2, HardDrive, Monitor, Network, Printer, Router, Server, Smartphone, Speaker, Tv,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { Device, Host } from "./mygo";

export interface TypeMeta { label: string; icon: LucideIcon; color: string }

export const deviceTypes: Record<string, TypeMeta> = {
  router: { label: "Router", icon: Router, color: "var(--c-teal)" },
  network: { label: "Network gear", icon: Network, color: "var(--c-cyan)" },
  computer: { label: "Computer", icon: Monitor, color: "var(--c-blue)" },
  server: { label: "Server", icon: Server, color: "var(--c-lime)" },
  vm: { label: "Virtual machine", icon: Box, color: "var(--c-lime)" },
  phone: { label: "Phone / tablet", icon: Smartphone, color: "var(--c-amber)" },
  printer: { label: "Printer", icon: Printer, color: "var(--c-orange)" },
  camera: { label: "Camera", icon: Cctv, color: "var(--c-rose)" },
  tv: { label: "TV", icon: Tv, color: "var(--c-cyan)" },
  media: { label: "Media / speaker", icon: Speaker, color: "var(--c-cyan)" },
  console: { label: "Game console", icon: Gamepad2, color: "var(--c-orange)" },
  nas: { label: "NAS / storage", icon: HardDrive, color: "var(--c-lime)" },
  iot: { label: "Smart device", icon: Cpu, color: "var(--c-amber)" },
  unknown: { label: "Unknown", icon: CircleHelp, color: "var(--c-slate)" },
};

export const osColors: Record<string, string> = {
  windows: "var(--c-blue)", linux: "var(--c-amber)", macos: "var(--c-slate)", ios: "var(--c-cyan)",
  android: "var(--c-lime)", bsd: "var(--c-rose)", network: "var(--c-teal)", embedded: "var(--c-orange)", unknown: "var(--border-strong)",
};

export const osLabels: Record<string, string> = {
  windows: "Windows", linux: "Linux", macos: "macOS", ios: "iOS", android: "Android", bsd: "BSD",
  network: "Network OS", embedded: "Embedded", unknown: "Unknown",
};

export function typeOf(h: Host, d?: Device): TypeMeta & { id: string } {
  const id = d?.customType || h.deviceType || "unknown";
  return { id, ...(deviceTypes[id] ?? deviceTypes.unknown!) };
}

/** The name a host is shown by: the user's, then its own, then its address. */
export function nameOf(h: Host, d?: Device): string {
  return d?.customName || h.hostname || (h.isGateway ? "Gateway" : "") || h.upnp?.friendlyName || h.vendor || h.ip;
}

export function latency(v: number): string {
  if (v < 0) return "—";
  if (v < 1) return "<1 ms";
  return v < 10 ? `${v.toFixed(1)} ms` : `${Math.round(v)} ms`;
}

export function duration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  return s < 60 ? `${s.toFixed(1)} s` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
}

export function ago(iso: string): string {
  if (!iso) return "—";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "—";
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)} d ago`;
  return new Date(iso).toLocaleDateString();
}

export function dateTime(iso: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

const webPorts = new Set([80, 81, 443, 591, 3000, 5000, 5001, 8000, 8006, 8008, 8080, 8081, 8088, 8096, 8123, 8443, 8888, 9000, 9090, 9443, 32400]);
const tlsWeb = new Set([443, 5001, 8006, 8443, 9443]);
/** Services worth a second look when they are open on a network. */
const riskyPorts = new Set([21, 23, 135, 139, 445, 1433, 2375, 3306, 3389, 5432, 5555, 5900, 6379, 9200, 11211, 27017]);

export const isWebPort = (p: number, service = "") => webPorts.has(p) || service.startsWith("http");
export const isRiskyPort = (p: number) => riskyPorts.has(p);
export function webURL(ip: string, port: number, service = "", tls = false): string {
  const https = tls || tlsWeb.has(port) || service.startsWith("https");
  const def = https ? 443 : 80;
  return `${https ? "https" : "http"}://${ip}${port === def ? "" : `:${port}`}`;
}

export async function copy(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.append(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  }
}

export function Switch(props: { on: boolean; onChange(v: boolean): void; label: ReactNode; hint?: ReactNode; disabled?: boolean }) {
  return (
    <label className={`switch ${props.on ? "on" : ""}`} onClick={() => !props.disabled && props.onChange(!props.on)} style={props.disabled ? { opacity: 0.5 } : undefined}>
      <i />
      <span>{props.label}{props.hint && <small>{props.hint}</small>}</span>
    </label>
  );
}

export function Seg<T extends string>(props: { value: T; options: { id: T; label: ReactNode; title?: string }[]; onChange(v: T): void }) {
  return (
    <div className="seg">
      {props.options.map((o) => (
        <button key={o.id} title={o.title} className={o.id === props.value ? "on" : ""} onClick={() => props.onChange(o.id)}>{o.label}</button>
      ))}
    </div>
  );
}

/** A button that opens a floating panel, closed by a click elsewhere or Escape. */
export function Popover(props: { button: (open: boolean, toggle: () => void) => ReactNode; children: (close: () => void) => ReactNode; align?: "left" | "right"; className?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const down = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", down);
    document.addEventListener("keydown", key);
    return () => { document.removeEventListener("mousedown", down); document.removeEventListener("keydown", key); };
  }, [open]);
  return (
    <div ref={ref} style={{ position: "relative", display: "inline-flex" }}>
      {props.button(open, () => setOpen((v) => !v))}
      {open && (
        <div className={props.className ?? "menu"} style={{ top: "calc(100% + 6px)", [props.align === "left" ? "left" : "right"]: 0 }}>
          {props.children(() => setOpen(false))}
        </div>
      )}
    </div>
  );
}

export function Empty(props: { icon: LucideIcon; title: string; children?: ReactNode }) {
  const Icon = props.icon;
  return (
    <div className="empty">
      <Icon />
      <h3>{props.title}</h3>
      {props.children && <p>{props.children}</p>}
    </div>
  );
}

export function TypeIcon({ meta, size = 30, os }: { meta: TypeMeta; size?: number; os?: { family: string; name: string } }) {
  const Icon = meta.icon;
  const logo = os && hasLogo(os.family, os.name);
  return <span className="dev-ico" style={{ color: logo ? "var(--text)" : meta.color, width: size, height: size }}>{logo ? <FamilyLogo family={os.family} name={os.name} size={Math.round(size * 0.56)} /> : <Icon />}</span>;
}

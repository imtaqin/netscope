import { CircleHelp, Cpu, Router } from "lucide-react";
import {
  siAlmalinux, siAlpinelinux, siAndroid, siApple, siAppletv, siArchlinux, siCentos, siCisco, siDebian, siEspressif, siFedora,
  siFreebsd, siGooglecast, siHomeassistant, siLg, siLinux, siMikrotik, siNetbsd, siOpenbsd, siOpenwrt, siOpnsense, siPfsense,
  siPlaystation, siProxmox, siQnap, siRaspberrypi, siRedhat, siRockylinux, siRoku, siSamsung, siSonos, siSynology, siTruenas,
  siUbiquiti, siUbuntu, siUnraid, siVmware,
} from "simple-icons";
import { extraLogos } from "./os-extra";
import type { OSGuess } from "./mygo";

interface Logo { path: string; color?: string }

/** A brand's logo in its own color, or in the text color where that color would not show (or is purple). */
const brand = (icon: { path: string; hex: string }, own = true): Logo => ({ path: icon.path, color: own ? `#${icon.hex}` : undefined });
const extra = (name: string, color?: string): Logo => ({ path: extraLogos[name] ?? "", color });

/** Logos by words of the OS name, the most specific first. */
const byName: [RegExp, Logo][] = [
  [/windows 11/i, extra("windows11", "#0078D4")],
  [/windows 10/i, extra("windows10", "#0078D4")],
  [/windows (xp|2000|server 2003)/i, extra("windowsxp", "#0078D4")],
  [/xbox/i, extra("xbox", "#107C10")],
  [/ubuntu/i, brand(siUbuntu)],
  [/debian/i, brand(siDebian)],
  [/raspberry/i, brand(siRaspberrypi)],
  [/openwrt/i, brand(siOpenwrt)],
  [/mikrotik|routeros/i, brand(siMikrotik, false)],
  [/cisco/i, brand(siCisco)],
  [/synology/i, brand(siSynology)],
  [/qnap/i, brand(siQnap, false)],
  [/proxmox/i, brand(siProxmox)],
  [/pfsense/i, brand(siPfsense, false)],
  [/opnsense/i, brand(siOpnsense)],
  [/truenas/i, brand(siTruenas)],
  [/unraid/i, brand(siUnraid)],
  [/esxi|vmware/i, brand(siVmware)],
  [/home assistant/i, brand(siHomeassistant)],
  [/tizen|samsung/i, brand(siSamsung, false)],
  [/webos/i, brand(siLg)],
  [/roku/i, brand(siRoku, false)],
  [/fire os/i, extra("amazonfiretv", "#FC4C02")],
  [/tvos|apple tv/i, brand(siAppletv, false)],
  [/cast os/i, brand(siGooglecast)],
  [/playstation/i, brand(siPlaystation)],
  [/nintendo/i, extra("nintendo", "#E60012")],
  [/rhel|red hat/i, brand(siRedhat)],
  [/centos/i, brand(siCentos, false)],
  [/fedora/i, brand(siFedora)],
  [/rocky/i, brand(siRockylinux)],
  [/alma/i, brand(siAlmalinux, false)],
  [/arch linux/i, brand(siArchlinux)],
  [/alpine/i, brand(siAlpinelinux, false)],
  [/ubiquiti|unifi/i, brand(siUbiquiti)],
  [/sonos/i, brand(siSonos, false)],
  [/esp firmware|espressif/i, brand(siEspressif)],
  [/freebsd/i, brand(siFreebsd)],
  [/openbsd/i, brand(siOpenbsd)],
  [/netbsd/i, brand(siNetbsd)],
];

const byFamily: Record<string, Logo> = {
  windows: extra("windows", "#0078D4"),
  linux: brand(siLinux),
  macos: brand(siApple, false),
  ios: brand(siApple, false),
  android: brand(siAndroid),
  bsd: brand(siFreebsd),
};

function logoFor(family: string, name: string): Logo | null {
  if (family === "unknown") return null;
  for (const [re, logo] of byName) if (re.test(name)) return logo;
  return byFamily[family] ?? null;
}

/** Whether an operating system has a brand logo. */
export const hasLogo = (family: string, name: string) => !!logoFor(family, name)?.path;

/** The logo of an operating system, or a plain icon for those without one. */
export function OSLogo({ os, size = 14 }: { os: Pick<OSGuess, "family" | "name">; size?: number }) {
  return <FamilyLogo family={os.family} name={os.name} size={size} />;
}

export function FamilyLogo({ family, name = "", size = 14 }: { family: string; name?: string; size?: number }) {
  const logo = logoFor(family, name);
  const style = { width: size, height: size, flex: "none" as const };
  if (!logo || !logo.path) {
    const Icon = family === "network" ? Router : family === "embedded" ? Cpu : CircleHelp;
    return <Icon style={{ ...style, color: "var(--muted)" }} />;
  }
  return (
    <svg viewBox="0 0 24 24" style={style} role="img" aria-hidden="true">
      <path d={logo.path} fill={logo.color ?? "currentColor"} />
    </svg>
  );
}

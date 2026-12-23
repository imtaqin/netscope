# NetScope

A desktop network scanner for the local network: finds every device, guesses its operating system, and scans its open ports. Built with Go and [MyGo](https://github.com/egoist/mygo), with a React front end. It needs no administrator rights and no raw sockets.

![Devices](docs/screenshots/01-devices.png)

## Download

Get the latest build from the [releases page](https://github.com/imtaqin/netscope/releases/latest):

- `netscope-setup-0.1.0-amd64.exe`: Windows installer
- `NetScope.exe`: portable executable, runs without installing

Windows 10 or later, 64-bit. It uses the WebView2 runtime that ships with Windows 11 and current Windows 10.

## Features

- **Device scan** of a subnet, range or list of hosts, using ARP, ICMP and TCP probes, with Quick, Balanced, Deep and Custom profiles.
- **OS detection** from SMB/NTLM, service banners, TTL, open ports and the MAC vendor, with a confidence score and the evidence behind it.
- **Port scanner** with presets up to all 65535 ports, service and version detection, TLS certificates and HTTP titles.
- **Names** from reverse DNS, NetBIOS, mDNS and UPnP; MAC vendor lookup from the IEEE registry.
- **Tools**: ping with a live chart, traceroute, DNS lookup, whois, HTTP and TLS inspector, subnet calculator, Wake-on-LAN, ARP table.
- **Discovery** of Bonjour (mDNS) and UPnP devices.
- **Inventory and history**: custom names, notes, favorites, new-device notifications, automatic rescans, export to CSV, JSON and HTML.

## Screenshots

| | |
|---|---|
| Cards ![Cards](docs/screenshots/02-cards.png) | Network map ![Map](docs/screenshots/03-map.png) |
| Device overview ![Overview](docs/screenshots/04-device-overview.png) | Device ports ![Ports](docs/screenshots/05-device-ports.png) |
| OS fingerprint ![Fingerprint](docs/screenshots/06-device-fingerprint.png) | Port scanner ![Port scanner](docs/screenshots/07-port-scanner.png) |
| Discovery ![Discovery](docs/screenshots/08-discovery.png) | Ping ![Ping](docs/screenshots/09-ping.png) |
| Traceroute ![Traceroute](docs/screenshots/10-traceroute.png) | DNS lookup ![DNS](docs/screenshots/11-dns.png) |
| Whois ![Whois](docs/screenshots/12-whois.png) | HTTP and TLS ![HTTP](docs/screenshots/13-http-tls.png) |
| Subnet calculator ![Subnet](docs/screenshots/14-subnet.png) | Wake-on-LAN ![WOL](docs/screenshots/15-wake-on-lan.png) |
| ARP table ![ARP](docs/screenshots/16-arp-table.png) | Network adapters ![Network](docs/screenshots/17-network.png) |
| History ![History](docs/screenshots/18-history.png) | Settings ![Settings](docs/screenshots/19-settings.png) |

Private details in the screenshots (MAC addresses, host names, upstream addresses) are masked.

## Run and build

Requires Go 1.27+ and Bun.

```sh
bun install
bun run dev     # development, with live reload
bun run build   # build/windows-amd64/NetScope.exe and the installer
```

`go run ./tools/nscli [target] [preset]` runs a scan from the command line.

## Notes

Developed and tested on Windows. Scan only networks you own or are allowed to test.

OS logos come from [Simple Icons](https://simpleicons.org) (CC0); the logos are trademarks of their owners.

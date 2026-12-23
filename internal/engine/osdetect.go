package engine

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
)

// OS detection without raw sockets: instead of the TCP/IP stack's quirks,
// which need crafted packets and administrator rights, it weighs what a
// host shows of itself. In order of how much each tells: the Windows
// version in its NTLM challenge, the greetings of its services, the names
// and services it advertises, the ports it listens on, the TTL its
// packets start with, and the maker of its network adapter.

type scorer struct {
	os       map[string]int
	dev      map[string]int
	osName   map[string]string // the most specific name seen, by family
	nameRank map[string]int
	evidence []Evidence
	model    string
	version  string
}

func newScorer() *scorer {
	return &scorer{os: map[string]int{}, dev: map[string]int{}, osName: map[string]string{}, nameRank: map[string]int{}}
}

// addOS counts evidence for an OS family.
func (s *scorer) addOS(family string, weight int, source, detail string) {
	s.os[family] += weight
	s.evidence = append(s.evidence, Evidence{Source: source, Detail: detail, Weight: weight})
}

// name records a specific name for a family; the heaviest wins.
func (s *scorer) name(family, name string, rank int) {
	if rank > s.nameRank[family] {
		s.osName[family], s.nameRank[family] = name, rank
	}
}

func (s *scorer) addDev(kind string, weight int) { s.dev[kind] += weight }

var familyNames = map[string]string{
	"windows": "Windows", "linux": "Linux", "macos": "macOS", "ios": "iOS / iPadOS", "android": "Android",
	"bsd": "BSD", "network": "Network OS", "embedded": "Embedded firmware", "unknown": "Unknown",
}

// vendorRule ties the maker of a network adapter to what it usually is in.
type vendorRule struct {
	match  []string
	dev    string
	devW   int
	family string
	osW    int
}

var vendorRules = []vendorRule{
	{[]string{"mikrotik", "routerboard"}, "router", 55, "network", 55},
	{[]string{"ubiquiti", "ruckus", "aruba", "cambium", "engenius", "meraki", "extreme networks", "juniper", "fortinet", "palo alto", "sonicwall", "watchguard", "ruijie", "h3c", "arista", "peplink", "draytek", "cisco", "omada", "grandstream"}, "network", 45, "network", 35},
	{[]string{"tp-link", "tplink", "netgear", "d-link", "zyxel", "tenda", "linksys", "belkin", "mercusys", "totolink", "keenetic", "actiontec", "arcadyan", "sagemcom", "technicolor", "zte", "fiberhome", "arris", "sercomm", "askey", "avm ", "eero", "compal broadband", "nokia shanghai bell", "alcatel", "mitrastar", "huawei device", "calix", "gemtek", "kaonmedia", "humax", "cig shanghai", "shenzhen bilian", "skyworth digital", "ubee"}, "router", 40, "linux", 20},
	{[]string{"hikvision", "dahua", "axis communications", "reolink", "uniview", "ezviz", "amcrest", "foscam", "hanwha", "vivotek", "wyze", "arlo", "ring llc", "tiandy", "xiongmai", "mobotix", "lorex", "annke", "imou"}, "camera", 60, "embedded", 35},
	{[]string{"hewlett packard", "hp inc"}, "computer", 12, "", 0},
	{[]string{"canon", "seiko epson", "epson", "brother industries", "lexmark", "xerox", "kyocera", "ricoh", "konica", "oki data", "zebra technologies", "sharp corporation", "pantum", "fuji xerox", "fujifilm business", "toshiba tec"}, "printer", 55, "embedded", 30},
	{[]string{"synology", "qnap", "asustor", "western digital", "terramaster", "drobo", "buffalo", "netapp", "ugreen"}, "nas", 55, "linux", 40},
	{[]string{"espressif", "tuya", "shelly", "itead", "sonoff", "shenzhen bilian", "ai-thinker", "beken", "bouffalo", "realtek semiconductor iot", "wiz connected", "signify", "philips lighting", "lifx", "ikea of sweden", "aqara", "lumi united", "xiaomi communications iot", "yeelight", "broadlink", "switchbot", "wemo", "nanoleaf", "ecobee", "nest labs", "tado", "meross", "govee", "texas instruments", "silicon laboratories", "telink", "particle industries", "smartthings", "hui zhou gaoshengda", "hangzhou broadlink", "shenzhen ogemray"}, "iot", 50, "embedded", 45},
	{[]string{"raspberry pi"}, "computer", 35, "linux", 55},
	{[]string{"sony interactive", "nintendo", "valve corporation"}, "console", 60, "embedded", 15},
	{[]string{"roku", "tcl king", "hisense", "vizio", "lg electronics", "skyworth", "tpv display", "sharp", "funai", "panasonic"}, "tv", 40, "linux", 20},
	{[]string{"sonos", "bose", "harman", "bang & olufsen", "denon", "yamaha", "onkyo", "libratone", "ultimate ears", "jbl"}, "media", 55, "embedded", 25},
	{[]string{"amazon technologies"}, "media", 30, "android", 25},
	{[]string{"google"}, "media", 22, "android", 22},
	{[]string{"vmware", "parallels", "qemu", "red hat", "xensource", "oracle virtualbox", "pcs systemtechnik", "proxmox", "microsoft corporation virtual"}, "vm", 55, "", 0},
	{[]string{"samsung"}, "phone", 22, "android", 22},
	{[]string{"xiaomi", "oppo", "vivo mobile", "oneplus", "realme", "motorola mobility", "honor device", "huawei", "tecno", "infinix", "transsion", "nothing technology", "fairphone", "hmd global", "zte corporation mobile", "guangdong oppo", "lenovo mobile", "meizu"}, "phone", 35, "android", 35},
	{[]string{"intel corporate", "intel corp", "realtek", "dell", "lenovo", "asustek", "micro-star", "giga-byte", "gigabyte", "acer", "azurewave", "liteon", "lite-on", "hon hai", "foxconn", "quanta", "wistron", "compal", "pegatron", "msi", "killer", "rivet networks", "framework computer", "asrock", "biostar", "supermicro", "mediatek", "qualcomm atheros", "broadcom", "chongqing fugui", "cloud network technology", "universal global scientific", "microsoft"}, "computer", 25, "", 0},
}

// classify works out a host's OS, kind of device and best name from
// everything known about it.
func classify(h *Host) {
	s := newScorer()
	vendor := strings.ToLower(h.Vendor)
	if h.UPnP != nil && vendor == "" {
		vendor = strings.ToLower(h.UPnP.Manufacturer)
	}
	open := map[int]*Port{}
	for i := range h.Ports {
		open[h.Ports[i].Port] = &h.Ports[i]
	}
	has := func(ports ...int) bool {
		for _, p := range ports {
			if open[p] != nil {
				return true
			}
		}
		return false
	}

	if h.IsSelf {
		family := map[string]string{"windows": "windows", "darwin": "macos", "linux": "linux", "freebsd": "bsd"}[runtime.GOOS]
		if family == "" {
			family = "unknown"
		}
		s.addOS(family, 200, "self", "this computer ("+runtime.GOOS+"/"+runtime.GOARCH+")")
		s.addDev("computer", 100)
	}

	// The TTL replies start with: 64 for Unix-likes, 128 for Windows, 255
	// for network gear. Each router on the way takes one off.
	if h.TTL > 0 {
		switch {
		case h.TTL <= 64:
			detail := fmt.Sprintf("TTL %d: a Unix-like stack (Linux, macOS, iOS, Android, BSD)", h.TTL)
			s.addOS("linux", 14, "ttl", detail)
			s.os["macos"] += 9
			s.os["ios"] += 9
			s.os["android"] += 9
			s.os["bsd"] += 4
			s.os["embedded"] += 6
		case h.TTL <= 128:
			s.addOS("windows", 32, "ttl", fmt.Sprintf("TTL %d: the Windows default", h.TTL))
		default:
			s.addOS("network", 22, "ttl", fmt.Sprintf("TTL %d: network equipment or an embedded stack", h.TTL))
			s.os["embedded"] += 14
		}
	}

	// SMB and NetBIOS.
	if smb := h.SMB; smb != nil {
		switch {
		case smb.OSName != "":
			s.addOS("windows", 95, "smb", "NTLM reports "+smb.OSName+" (build "+smb.OSVersion+")")
			s.name("windows", smb.OSName, 100)
			s.version = smb.OSVersion
			s.addDev("computer", 30)
			if strings.Contains(smb.OSName, "Server") && !strings.Contains(smb.OSName, "/") {
				s.addDev("server", 40)
			}
		case smb.OSVersion != "":
			s.addOS("linux", 30, "smb", "SMB server reports version "+smb.OSVersion+", as Samba does")
			s.name("linux", "Linux (Samba)", 20)
			s.addDev("nas", 12)
		default:
			s.addOS("windows", 12, "smb", "speaks SMB "+smb.Dialect)
		}
	}
	if nb := h.NetBIOS; nb != nil {
		s.addOS("windows", 22, "netbios", "answers NetBIOS as "+nb.Name)
		s.os["linux"] += 6
		s.addDev("computer", 12)
	}

	// Ports.
	if has(135) && has(445) {
		s.addOS("windows", 40, "ports", "MSRPC (135) and SMB (445) are open")
		s.addDev("computer", 20)
	} else if has(135) {
		s.addOS("windows", 28, "ports", "MSRPC (135) is open")
	} else if has(445, 139) {
		s.addOS("windows", 10, "ports", "SMB is open")
		s.os["linux"] += 8
	}
	if has(3389) {
		s.addOS("windows", 24, "ports", "Remote Desktop (3389) is open")
		s.addDev("computer", 15)
	}
	if has(5985, 5986) {
		s.addOS("windows", 22, "ports", "WinRM is open")
	}
	if has(5357) {
		s.addOS("windows", 16, "ports", "Web Services for Devices (5357) is open")
	}
	if has(7680) {
		s.addOS("windows", 20, "ports", "Windows Delivery Optimization (7680) is open")
	}
	if has(62078) {
		s.addOS("ios", 70, "ports", "iPhone sync (62078) is open")
		s.addDev("phone", 55)
	}
	if has(548) {
		s.addOS("macos", 30, "ports", "Apple Filing Protocol (548) is open")
	}
	if has(3283) || has(88) && has(5900) {
		s.addOS("macos", 30, "ports", "Apple Remote Desktop is open")
		s.addDev("computer", 20)
	}
	if has(5555) {
		s.addOS("android", 40, "ports", "Android Debug Bridge (5555) is open")
	}
	if has(6466, 6467) {
		s.addOS("android", 45, "ports", "Android TV remote service is open")
		s.addDev("tv", 50)
	}
	if has(8008, 8009) && !has(22) {
		s.addOS("android", 22, "ports", "Google Cast ports are open")
		s.addDev("media", 30)
	}
	if has(8001, 8002) && strings.Contains(vendor, "samsung") {
		s.addOS("linux", 40, "ports", "Samsung Smart TV API is open")
		s.name("linux", "Tizen (Samsung TV)", 60)
		s.addDev("tv", 70)
	}
	if has(8060) {
		s.addOS("linux", 30, "ports", "Roku control port (8060) is open")
		s.name("linux", "Roku OS", 60)
		s.addDev("tv", 60)
	}
	if has(9100, 515) {
		s.addOS("embedded", 35, "ports", "printing ports are open")
		s.addDev("printer", 60)
	}
	if has(631) && !has(9100, 515) {
		s.os["linux"] += 6
		s.os["macos"] += 6
		s.addDev("printer", 10)
	}
	if has(554, 8554, 37777, 34567) {
		s.addOS("embedded", 25, "ports", "video streaming ports are open")
		s.addDev("camera", 45)
	}
	if has(8291, 8728, 8729) {
		s.addOS("network", 70, "ports", "MikroTik Winbox/API is open")
		s.name("network", "MikroTik RouterOS", 90)
		s.addDev("router", 60)
	}
	if has(7547) {
		s.addOS("linux", 12, "ports", "TR-069 management (7547) is open")
		s.addDev("router", 30)
	}
	if has(1883, 8883) {
		s.addDev("iot", 15)
	}
	if has(22) {
		s.addOS("linux", 12, "ports", "SSH (22) is open")
		s.os["macos"] += 5
		s.os["bsd"] += 3
		s.os["network"] += 4
	}
	if has(111, 2049) {
		s.addOS("linux", 18, "ports", "RPC/NFS is open")
	}
	if has(5000, 5001) && strings.Contains(vendor, "synology") {
		s.name("linux", "Synology DSM", 80)
	}
	if has(8006) {
		s.addOS("linux", 30, "ports", "Proxmox VE (8006) is open")
		s.name("linux", "Proxmox VE (Debian)", 70)
		s.addDev("server", 40)
	}
	if has(902) && has(443) {
		s.addOS("bsd", 5, "ports", "VMware ports are open")
		s.addDev("server", 25)
	}
	if has(32400) {
		s.addDev("server", 10)
	}
	if has(53) && h.IsGateway {
		s.addDev("router", 25)
	}
	servers := 0
	for _, p := range []int{25, 110, 143, 389, 636, 1433, 1521, 3306, 5432, 6379, 9200, 27017, 2375, 6443, 8006, 9090, 11211, 5672} {
		if has(p) {
			servers++
		}
	}
	if servers > 0 {
		s.addDev("server", 20+10*servers)
	}

	// What services say about themselves.
	for _, p := range h.Ports {
		text := strings.ToLower(p.Banner + " " + p.Product + " " + p.Version)
		httpText := ""
		if p.HTTP != nil {
			httpText = strings.ToLower(p.HTTP.Server + " | " + p.HTTP.Title + " | " + p.HTTP.PoweredBy + " | " + p.HTTP.Auth)
		}
		if p.TLS != nil {
			httpText += " | " + strings.ToLower(p.TLS.Subject+" "+p.TLS.Issuer)
		}
		src := fmt.Sprintf("%s/%d", p.Service, p.Port)
		if p.Service == "ssh" {
			switch {
			case strings.Contains(text, "openssh_for_windows"):
				s.addOS("windows", 60, src, "OpenSSH for Windows")
			case strings.Contains(text, "ubuntu"):
				s.addOS("linux", 60, src, "OpenSSH built for Ubuntu")
				s.name("linux", "Ubuntu Linux", 70)
			case strings.Contains(text, "debian"):
				s.addOS("linux", 60, src, "OpenSSH built for Debian")
				s.name("linux", "Debian Linux", 70)
			case strings.Contains(text, "raspbian"):
				s.addOS("linux", 60, src, "OpenSSH built for Raspberry Pi OS")
				s.name("linux", "Raspberry Pi OS", 75)
			case strings.Contains(text, "freebsd"):
				s.addOS("bsd", 65, src, "OpenSSH built for FreeBSD")
				s.name("bsd", "FreeBSD", 70)
			case strings.Contains(text, "netbsd"), strings.Contains(text, "openbsd"):
				s.addOS("bsd", 65, src, "OpenSSH built for a BSD")
			case strings.Contains(text, "dropbear"):
				s.addOS("linux", 40, src, "Dropbear SSH, as embedded Linux uses")
				s.name("linux", "Embedded Linux", 40)
			case strings.Contains(text, "rosssh"):
				s.addOS("network", 80, src, "MikroTik's SSH server")
				s.name("network", "MikroTik RouterOS", 90)
				s.addDev("router", 50)
			case strings.Contains(text, "cisco"):
				s.addOS("network", 75, src, "Cisco's SSH server")
				s.name("network", "Cisco IOS", 85)
				s.addDev("network", 50)
			case strings.Contains(text, "openssh"):
				s.addOS("linux", 16, src, "runs OpenSSH")
				s.os["macos"] += 8
				s.os["bsd"] += 5
			}
		}
		for _, r := range bannerRules {
			if containsAny(httpText, r.match...) || (r.banner && containsAny(text, r.match...)) {
				if r.family != "" {
					s.addOS(r.family, r.osW, src, r.detail)
					if r.name != "" {
						s.name(r.family, r.name, r.osW)
					}
				}
				if r.dev != "" {
					s.addDev(r.dev, r.devW)
				}
			}
		}
		if p.Service == "telnet" && !has(22) {
			s.os["embedded"] += 10
			s.os["network"] += 8
		}
	}

	// UPnP.
	if u := h.UPnP; u != nil {
		srv := strings.ToLower(u.Server)
		all := strings.ToLower(u.DeviceType + " " + u.ModelName + " " + u.Description + " " + u.FriendlyName + " " + u.Manufacturer + " " + strings.Join(u.Targets, " "))
		switch {
		case strings.Contains(srv, "windows"):
			s.addOS("windows", 45, "upnp", "UPnP server: "+u.Server)
		case strings.Contains(srv, "linux"):
			s.addOS("linux", 35, "upnp", "UPnP server: "+u.Server)
		case strings.Contains(srv, "darwin"), strings.Contains(srv, "mac os"):
			s.addOS("macos", 35, "upnp", "UPnP server: "+u.Server)
		case strings.Contains(srv, "android"):
			s.addOS("android", 40, "upnp", "UPnP server: "+u.Server)
		case strings.Contains(srv, "freebsd"):
			s.addOS("bsd", 40, "upnp", "UPnP server: "+u.Server)
		}
		switch {
		case containsAny(all, "internetgatewaydevice", "wanipconnection", "wandevice", "wfadevice", "router"):
			s.addDev("router", 60)
		case containsAny(all, "mediarenderer", "dial-multiscreen", "smart tv", "bravia", "webos", "tizen", "roku"):
			s.addDev("tv", 45)
		case containsAny(all, "mediaserver"):
			s.addDev("nas", 15)
			s.addDev("media", 15)
		case containsAny(all, "printer"):
			s.addDev("printer", 50)
		case containsAny(all, "networkcamera", "ipcamera", "digitalsecuritycamera"):
			s.addDev("camera", 55)
		case containsAny(all, "zoneplayer", "speaker"):
			s.addDev("media", 55)
		case containsAny(all, "basic:1"):
			s.addDev("iot", 8)
		}
		if strings.Contains(all, "webos") {
			s.addOS("linux", 40, "upnp", "LG webOS TV")
			s.name("linux", "webOS (LG TV)", 70)
		}
		if strings.Contains(all, "xbox") {
			s.addOS("windows", 30, "upnp", "Xbox")
			s.name("windows", "Xbox OS", 60)
			s.addDev("console", 70)
		}
		if strings.Contains(all, "playstation") {
			s.addDev("console", 70)
			s.addOS("bsd", 30, "upnp", "PlayStation")
			s.name("bsd", "PlayStation system software", 60)
		}
		if m := strings.TrimSpace(u.ModelName + " " + u.ModelNumber); m != "" {
			s.model = strings.TrimSpace(u.Manufacturer + " " + m)
		}
	}

	// mDNS services.
	apple := strings.Contains(vendor, "apple")
	for _, svc := range h.Services {
		model := firstOf(svc.TXT, "model", "md", "am", "ty")
		if model != "" && s.model == "" && svc.Type != "_ipp._tcp" {
			s.model = model
		}
		low := strings.ToLower(model)
		switch svc.Type {
		case "_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_device-info._tcp", "_apple-mobdev2._tcp", "_sleep-proxy._udp", "_touch-able._tcp", "_mediaremotetv._tcp":
			switch {
			case containsAny(low, "macbook", "imac", "macmini", "macpro", "macstudio", "mac1", "mac2"):
				s.addOS("macos", 75, "mdns", "advertises "+svc.Type+" as "+model)
				s.addDev("computer", 60)
			case strings.Contains(low, "appletv"):
				s.addOS("ios", 60, "mdns", "advertises "+svc.Type+" as "+model)
				s.name("ios", "tvOS (Apple TV)", 80)
				s.addDev("tv", 70)
			case strings.Contains(low, "audioaccessory"):
				s.addOS("ios", 55, "mdns", "advertises "+svc.Type+" as "+model)
				s.name("ios", "audioOS (HomePod)", 80)
				s.addDev("media", 70)
			case containsAny(low, "iphone", "ipad", "ipod"):
				s.addOS("ios", 75, "mdns", "advertises "+svc.Type+" as "+model)
				s.addDev("phone", 60)
			case svc.Type == "_apple-mobdev2._tcp":
				s.addOS("ios", 60, "mdns", "advertises Apple mobile device sync")
				s.addDev("phone", 50)
			case apple || svc.Type == "_companion-link._tcp":
				s.addOS("macos", 22, "mdns", "advertises "+svc.Type)
				s.os["ios"] += 18
			default:
				// AirPlay is also in TVs and speakers of other makers.
				s.addDev("media", 25)
			}
		case "_googlecast._tcp":
			s.addOS("android", 40, "mdns", "Google Cast device"+ifNotEmpty(" ("+model+")", model))
			s.name("android", "Cast OS / Android TV", 50)
			s.addDev("media", 45)
			if containsAny(low, "tv", "bravia", "shield") {
				s.addDev("tv", 30)
			}
		case "_androidtvremote2._tcp":
			s.addOS("android", 70, "mdns", "Android TV remote service")
			s.name("android", "Android TV", 80)
			s.addDev("tv", 70)
		case "_amzn-wplay._tcp":
			s.addOS("android", 60, "mdns", "Amazon Fire TV / Echo")
			s.name("android", "Fire OS", 80)
			s.addDev("media", 55)
		case "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_scanner._tcp", "_uscan._tcp":
			s.addOS("embedded", 30, "mdns", "advertises printing ("+svc.Type+")")
			s.addDev("printer", 65)
			if ty := firstOf(svc.TXT, "ty", "product"); ty != "" && s.model == "" {
				s.model = strings.Trim(ty, "()")
			}
		case "_workstation._tcp":
			s.addOS("linux", 45, "mdns", "Avahi workstation announcement")
			s.addDev("computer", 20)
		case "_smb._tcp", "_afpovertcp._tcp", "_adisk._tcp":
			if apple {
				s.addOS("macos", 30, "mdns", "shares files over "+svc.Type)
				s.addDev("computer", 15)
			} else {
				s.addDev("nas", 20)
			}
		case "_hap._tcp", "_homekit._tcp", "_matter._tcp", "_matterc._udp", "_esphomelib._tcp", "_hue._tcp", "_miio._udp":
			s.addOS("embedded", 35, "mdns", "smart home accessory ("+svc.Type+")")
			s.addDev("iot", 55)
		case "_sonos._tcp", "_spotify-connect._tcp":
			s.addDev("media", 45)
		case "_home-assistant._tcp":
			s.addOS("linux", 45, "mdns", "Home Assistant")
			s.addDev("server", 40)
		case "_nvstream._tcp":
			s.addOS("windows", 30, "mdns", "NVIDIA GameStream host")
		case "_rdlink._tcp":
			s.addOS("macos", 25, "mdns", "Apple Rapport")
		}
	}

	// The adapter's maker.
	if vendor != "" {
		for _, r := range vendorRules {
			if containsAny(vendor, r.match...) {
				s.addDev(r.dev, r.devW)
				if r.family != "" {
					s.addOS(r.family, r.osW, "vendor", "adapter by "+h.Vendor)
				}
				break
			}
		}
	}
	if apple {
		s.evidence = append(s.evidence, Evidence{Source: "vendor", Detail: "adapter by Apple", Weight: 30})
		s.os["macos"] += 26
		s.os["ios"] += 30
		if has(22, 88, 445, 548, 5900, 3283) {
			s.addOS("macos", 40, "ports", "an Apple device with computer services open")
			s.addDev("computer", 40)
		}
	}
	if h.RandomMAC {
		// Private addresses are what phones, tablets and laptops use.
		s.evidence = append(s.evidence, Evidence{Source: "mac", Detail: "private (randomized) MAC address, as phones and laptops use", Weight: 10})
		s.os["ios"] += 12
		s.os["android"] += 12
		s.os["windows"] += 4
		// One that runs services is a virtual machine or a container
		// rather than a phone.
		if len(h.Ports) == 0 || has(62078, 5555) {
			s.addDev("phone", 18)
		} else if has(22) || servers > 0 {
			s.addDev("vm", 16)
		}
	}
	if h.IsGateway {
		s.addDev("router", 60)
		s.addOS("network", 12, "role", "the network's default gateway")
		s.os["linux"] += 12
	}

	// The verdict.
	type kv struct {
		k string
		v int
	}
	rank := func(m map[string]int) []kv {
		out := make([]kv, 0, len(m))
		for k, v := range m {
			if v > 0 {
				out = append(out, kv{k, v})
			}
		}
		sort.Slice(out, func(a, b int) bool {
			if out[a].v != out[b].v {
				return out[a].v > out[b].v
			}
			return out[a].k < out[b].k
		})
		return out
	}
	guess := OSGuess{Family: "unknown", Name: "Unknown", Evidence: s.evidence}
	if ranked := rank(s.os); len(ranked) > 0 && ranked[0].v >= 14 {
		top := ranked[0]
		second := 0
		if len(ranked) > 1 {
			second = ranked[1].v
		}
		// Confidence grows with the evidence and shrinks with a close
		// runner-up.
		conf := float64(min(top.v, 96))
		conf *= float64(top.v) / float64(top.v+second/2)
		guess.Family = top.k
		guess.Confidence = max(10, min(int(conf), 99))
		guess.Name = familyNames[top.k]
		if n := s.osName[top.k]; n != "" {
			guess.Name = n
		}
		if top.k == "linux" && top.v < 20 && s.osName[top.k] == "" {
			guess.Name = "Unix-like (Linux, macOS or mobile)"
		}
		guess.Version = s.version
		if top.k != "windows" {
			guess.Version = ""
		}
		// An Apple device that could be either.
		if apple && (top.k == "ios" || top.k == "macos") && second > 0 && top.v-second < 15 && s.osName[top.k] == "" {
			guess.Name = "Apple (iOS or macOS)"
		}
	}
	if h.IsSelf {
		guess.Confidence = 100
		if name := selfOSName(); name != "" {
			guess.Name = name
		}
	}
	if guess.Evidence == nil {
		guess.Evidence = []Evidence{}
	}
	sort.SliceStable(guess.Evidence, func(a, b int) bool { return guess.Evidence[a].Weight > guess.Evidence[b].Weight })
	h.OS = guess

	// The kind of device: what was seen, else what the OS suggests.
	switch guess.Family {
	case "windows", "macos":
		s.addDev("computer", 30)
	case "ios", "android":
		s.addDev("phone", 25)
	case "linux":
		if has(22) || servers > 0 {
			s.addDev("server", 14)
		}
		s.addDev("computer", 10)
	case "network":
		s.addDev("router", 25)
	case "embedded":
		s.addDev("iot", 12)
	}
	h.DeviceType = "unknown"
	if ranked := rank(s.dev); len(ranked) > 0 && ranked[0].v >= 12 {
		h.DeviceType = ranked[0].k
	}
	h.Model = truncate(s.model, 80)
	pickName(h)
}

// bannerRule ties words in a service's answer to an OS or a kind of device.
type bannerRule struct {
	match  []string
	family string
	osW    int
	name   string
	dev    string
	devW   int
	detail string
	banner bool // also look in non-HTTP banners
}

var bannerRules = []bannerRule{
	{[]string{"microsoft-iis", "microsoft-httpapi", "microsoft-windows"}, "windows", 60, "", "", 0, "Microsoft web server", true},
	{[]string{"routeros", "mikrotik"}, "network", 80, "MikroTik RouterOS", "router", 55, "MikroTik RouterOS", true},
	{[]string{"openwrt", "luci"}, "linux", 65, "OpenWrt", "router", 50, "OpenWrt web interface", true},
	{[]string{"dd-wrt"}, "linux", 65, "DD-WRT", "router", 50, "DD-WRT web interface", true},
	{[]string{"pfsense", "opnsense"}, "bsd", 70, "pfSense / OPNsense (FreeBSD)", "router", 55, "firewall web interface", false},
	{[]string{"synology", "diskstation"}, "linux", 65, "Synology DSM", "nas", 70, "Synology DiskStation", false},
	{[]string{"qnap", "qts"}, "linux", 60, "QNAP QTS", "nas", 70, "QNAP NAS", false},
	{[]string{"truenas", "freenas"}, "bsd", 45, "TrueNAS", "nas", 70, "TrueNAS", false},
	{[]string{"unraid"}, "linux", 60, "Unraid", "nas", 60, "Unraid", false},
	{[]string{"proxmox"}, "linux", 65, "Proxmox VE (Debian)", "server", 55, "Proxmox VE", false},
	{[]string{"vmware esxi", "esxi"}, "linux", 20, "VMware ESXi", "server", 60, "VMware ESXi", false},
	{[]string{"unifi", "ubiquiti", "edgeos"}, "linux", 45, "Ubiquiti (Linux)", "network", 50, "Ubiquiti device", false},
	{[]string{"tp-link", "tplink", "archer", "netgear", "d-link", "tenda", "zte", "huawei", "hg8", "fiberhome", "zyxel", "asuswrt", "keenetic", "linksys", "mercusys", "gpon", "home gateway", "router", "broadband"}, "linux", 25, "Embedded Linux", "router", 40, "router web interface", false},
	{[]string{"hikvision", "dnvrs-webs", "app-webs", "dvr", "nvr", "ip camera", "ipcam", "netsurveillance", "web service", "dahua", "webcam", "network camera", "onvif", "reolink", "axis"}, "embedded", 40, "Embedded Linux (camera)", "camera", 60, "camera web interface", false},
	{[]string{"hp http server", "hp-chaisoe", "laserjet", "officejet", "deskjet", "epson", "brother", "canon", "kyocera", "lexmark", "xerox", "ricoh", "printer", "virata-emweb", "ks_http", "konica"}, "embedded", 40, "Printer firmware", "printer", 60, "printer web interface", false},
	{[]string{"airtunes", "airplay"}, "macos", 12, "", "media", 20, "AirPlay receiver", true},
	{[]string{"tasmota", "esphome", "shelly", "espressif", "esp8266", "esp32", "tuya", "wled"}, "embedded", 55, "ESP firmware", "iot", 65, "smart home firmware", true},
	{[]string{"home assistant"}, "linux", 45, "Home Assistant OS", "server", 40, "Home Assistant", false},
	{[]string{"pi-hole", "octoprint", "raspberry"}, "linux", 50, "Raspberry Pi OS", "computer", 20, "Raspberry Pi software", false},
	{[]string{"plex media", "jellyfin", "emby"}, "", 0, "", "server", 35, "", false},
	{[]string{"lighttpd", "goahead", "mini_httpd", "micro_httpd", "boa/", "uhttpd", "thttpd", "rompager", "mongoose", "busybox"}, "linux", 22, "Embedded Linux", "", 0, "an embedded web server", true},
	{[]string{"(ubuntu)"}, "linux", 60, "Ubuntu Linux", "", 0, "web server built for Ubuntu", true},
	{[]string{"(debian)"}, "linux", 60, "Debian Linux", "", 0, "web server built for Debian", true},
	{[]string{"(centos)", "(red hat", "(rocky", "(almalinux", "(fedora)"}, "linux", 60, "RHEL-family Linux", "", 0, "web server built for a Red Hat-family Linux", true},
	{[]string{"(win32)", "(win64)"}, "windows", 55, "", "", 0, "web server built for Windows", true},
	{[]string{"(unix)", "apache", "nginx"}, "linux", 10, "", "", 0, "a Unix web server", false},
	{[]string{"cisco"}, "network", 55, "Cisco IOS", "network", 50, "Cisco device", true},
	{[]string{"webos"}, "linux", 45, "webOS (LG TV)", "tv", 60, "LG webOS", true},
	{[]string{"samsung", "tizen"}, "linux", 20, "Tizen", "tv", 20, "Samsung device", false},
	{[]string{"sonos"}, "linux", 40, "Sonos", "media", 70, "Sonos speaker", true},
	{[]string{"vsftpd", "proftpd", "pure-ftpd", "postfix", "exim", "dovecot"}, "linux", 25, "", "", 0, "Unix server software", true},
}

func firstOf(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(m[k]); v != "" {
			return v
		}
	}
	return ""
}

func ifNotEmpty(s, cond string) string {
	if cond == "" {
		return ""
	}
	return s
}

// pickName chooses the name a host is shown by: the one it gives itself
// over the one a server gives it.
func pickName(h *Host) {
	order := []string{"self", "mdns", "netbios", "smb", "dns", "upnp"}
	seen := map[string]bool{}
	names := h.Names[:0:0]
	for _, n := range h.Names {
		key := strings.ToLower(n.Name) + "|" + n.Source
		if n.Name != "" && !seen[key] {
			seen[key] = true
			names = append(names, n)
		}
	}
	h.Names = names
	h.Hostname = ""
	for _, src := range order {
		for _, n := range h.Names {
			if n.Source == src {
				h.Hostname = n.Name
				return
			}
		}
	}
}

func selfOSName() string {
	switch runtime.GOOS {
	case "windows":
		return windowsSelfName()
	case "darwin":
		return "macOS"
	case "linux":
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
					return strings.Trim(v, `"`)
				}
			}
		}
		return "Linux"
	}
	return ""
}

package engine

import (
	"net/netip"
	"sort"
	"strings"
)

// Interface is a network adapter of this machine.
type Interface struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Type        string   `json:"type"` // ethernet, wifi, virtual, loopback, other
	MAC         string   `json:"mac"`
	Vendor      string   `json:"vendor"`
	IP          string   `json:"ip"`
	Prefix      int      `json:"prefix"`
	CIDR        string   `json:"cidr"` // the network, as 192.168.1.0/24
	Netmask     string   `json:"netmask"`
	Gateway     string   `json:"gateway"`
	DNS         []string `json:"dns"`
	DHCPServer  string   `json:"dhcpServer"`
	IPv6        []string `json:"ipv6"`
	Up          bool     `json:"up"`
	SpeedMbps   int      `json:"speedMbps"`
	MTU         int      `json:"mtu"`
	Hosts       int      `json:"hosts"`
	Primary     bool     `json:"primary"` // the one the default route uses
	Index       int      `json:"index"`
	metric      uint32
}

func (i Interface) addr() (netip.Addr, bool) {
	a, err := netip.ParseAddr(i.IP)
	return a, err == nil && a.Is4()
}

func (i Interface) prefix() (netip.Prefix, bool) {
	a, ok := i.addr()
	if !ok || i.Prefix <= 0 {
		return netip.Prefix{}, false
	}
	p, err := a.Prefix(i.Prefix)
	return p, err == nil
}

// Interfaces lists the machine's network adapters: the one the default
// route uses first, then the others that are up, then the rest.
func Interfaces() ([]Interface, error) {
	list, err := listInterfaces()
	if err != nil {
		return nil, err
	}
	best := -1
	for i := range list {
		it := &list[i]
		if p, ok := it.prefix(); ok {
			it.CIDR = p.Masked().String()
			var mask uint32
			if it.Prefix > 0 {
				mask = ^uint32(0) << (32 - it.Prefix)
			}
			it.Netmask = numIP(mask).String()
			it.Hosts = 1 << (32 - it.Prefix)
			if it.Prefix <= 30 {
				it.Hosts -= 2
			}
		}
		it.Vendor = VendorOf(it.MAC)
		if it.Type == "" {
			it.Type = guessIfaceType(it.Name + " " + it.Description)
		}
		if it.Up && it.Gateway != "" && it.IP != "" && (best < 0 || it.metric < list[best].metric) {
			best = i
		}
	}
	if best >= 0 {
		list[best].Primary = true
	}
	rank := func(it Interface) int {
		switch {
		case it.Primary:
			return 0
		case it.Up && it.IP != "" && it.Type != "loopback" && it.Type != "virtual":
			return 1
		case it.Up && it.IP != "" && it.Type != "loopback":
			return 2
		case it.Up:
			return 3
		}
		return 4
	}
	sort.SliceStable(list, func(a, b int) bool { return rank(list[a]) < rank(list[b]) })
	return list, nil
}

func guessIfaceType(s string) string {
	s = strings.ToLower(s)
	switch {
	case strings.Contains(s, "loopback") || s == "lo " || strings.HasPrefix(s, "lo0"):
		return "loopback"
	case containsAny(s, "virtual", "vmware", "hyper-v", "vethernet", "virtualbox", "tap-", "tap ", "wsl", "docker", "tunnel", "vpn", "wireguard", "tailscale", "zerotier", "bluetooth", "npcap", "veth", "br-", "virbr", "utun", "pseudo"):
		return "virtual"
	case containsAny(s, "wi-fi", "wifi", "wireless", "wlan", "802.11"):
		return "wifi"
	case containsAny(s, "ethernet", "gbe", "gigabit", "realtek pcie", "eth", "enp", "eno", "local area"):
		return "ethernet"
	}
	return "other"
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// localNet is what a scan needs to know about this machine's networks.
type localNet struct {
	ifaces   []Interface
	self     map[netip.Addr]Interface
	gateways map[netip.Addr]bool
}

func newLocalNet() *localNet {
	ln := &localNet{self: map[netip.Addr]Interface{}, gateways: map[netip.Addr]bool{}}
	ifaces, _ := Interfaces()
	for _, it := range ifaces {
		if !it.Up || it.Type == "loopback" {
			continue
		}
		a, ok := it.addr()
		if !ok {
			continue
		}
		ln.ifaces = append(ln.ifaces, it)
		ln.self[a] = it
		if g, err := netip.ParseAddr(it.Gateway); err == nil {
			ln.gateways[g] = true
		}
	}
	return ln
}

// onLink returns the interface whose network holds ip, if any.
func (ln *localNet) onLink(ip netip.Addr) (Interface, bool) {
	for _, it := range ln.ifaces {
		if p, ok := it.prefix(); ok && p.Contains(ip) {
			return it, true
		}
	}
	return Interface{}, false
}

// multicastIfaces returns the interfaces worth sending multicast queries
// from: those with a network that holds one of the targets, else all.
func (ln *localNet) multicastIfaces(targets []netip.Addr) []Interface {
	var out []Interface
	for _, it := range ln.ifaces {
		p, ok := it.prefix()
		if !ok {
			continue
		}
		for _, t := range targets {
			if p.Contains(t) {
				out = append(out, it)
				break
			}
		}
	}
	if len(out) == 0 {
		return ln.ifaces
	}
	return out
}

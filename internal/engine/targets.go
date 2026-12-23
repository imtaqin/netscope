package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// MaxTargets is the most addresses one scan takes.
const MaxTargets = 65536

func ipNum(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func numIP(n uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}

// TargetInfo describes what a target expression covers.
type TargetInfo struct {
	Count int    `json:"count"`
	First string `json:"first"`
	Last  string `json:"last"`
	Error string `json:"error"`
}

// DescribeTargets counts the addresses of a target expression without
// resolving names.
func DescribeTargets(spec string) TargetInfo {
	addrs, err := ParseTargets(context.Background(), spec, false)
	if err != nil {
		return TargetInfo{Error: err.Error()}
	}
	info := TargetInfo{Count: len(addrs)}
	if len(addrs) > 0 {
		info.First, info.Last = addrs[0].String(), addrs[len(addrs)-1].String()
	}
	return info
}

// ParseTargets expands a target expression into IPv4 addresses, in order
// and without duplicates. It takes CIDRs (192.168.1.0/24), ranges
// (192.168.1.10-192.168.1.50 or 192.168.1.10-50), single addresses and,
// with resolve, host names, separated by commas, spaces or new lines.
func ParseTargets(ctx context.Context, spec string, resolve bool) ([]netip.Addr, error) {
	fields := strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r' })
	if len(fields) == 0 {
		return nil, errors.New("enter a network, a range or an address to scan")
	}
	seen := map[uint32]bool{}
	var out []netip.Addr
	add := func(n uint32) error {
		if seen[n] {
			return nil
		}
		if len(out) >= MaxTargets {
			return fmt.Errorf("too many addresses: a scan takes at most %d", MaxTargets)
		}
		seen[n] = true
		out = append(out, numIP(n))
		return nil
	}
	for _, f := range fields {
		switch {
		case strings.Contains(f, "/"):
			p, err := netip.ParsePrefix(f)
			if err != nil {
				// 192.168.1.5/24 names a host of the network: take the network.
				if a, bits, ok := strings.Cut(f, "/"); ok {
					if ip, e1 := netip.ParseAddr(a); e1 == nil {
						if n, e2 := strconv.Atoi(bits); e2 == nil {
							p, err = ip.Prefix(n)
						}
					}
				}
				if err != nil {
					return nil, fmt.Errorf("%q is not a network", f)
				}
			}
			p = p.Masked()
			if !p.Addr().Is4() {
				return nil, fmt.Errorf("%q: only IPv4 networks are scanned", f)
			}
			if p.Bits() < 16 {
				return nil, fmt.Errorf("%q is too large: the largest network scanned is a /16", f)
			}
			first := ipNum(p.Addr())
			size := uint32(1) << (32 - p.Bits())
			lo, hi := first, first+size-1
			if p.Bits() <= 30 { // leave out the network and broadcast addresses
				lo, hi = lo+1, hi-1
			}
			for n := lo; ; n++ {
				if err := add(n); err != nil {
					return nil, err
				}
				if n == hi {
					break
				}
			}
		case strings.Contains(f, "-") && isRange(f):
			a, b, _ := strings.Cut(f, "-")
			from, err := netip.ParseAddr(a)
			if err != nil || !from.Is4() {
				return nil, fmt.Errorf("%q is not a range of addresses", f)
			}
			var to netip.Addr
			if n, err := strconv.Atoi(b); err == nil && n >= 0 && n <= 255 {
				o := from.As4()
				o[3] = byte(n)
				to = netip.AddrFrom4(o)
			} else if to, err = netip.ParseAddr(b); err != nil || !to.Is4() {
				return nil, fmt.Errorf("%q is not a range of addresses", f)
			}
			lo, hi := ipNum(from), ipNum(to)
			if hi < lo {
				lo, hi = hi, lo
			}
			if hi-lo >= MaxTargets {
				return nil, fmt.Errorf("%q is too large: a scan takes at most %d addresses", f, MaxTargets)
			}
			for n := lo; ; n++ {
				if err := add(n); err != nil {
					return nil, err
				}
				if n == hi {
					break
				}
			}
		default:
			if ip, err := netip.ParseAddr(f); err == nil {
				if !ip.Unmap().Is4() {
					return nil, fmt.Errorf("%q: only IPv4 addresses are scanned", f)
				}
				if err := add(ipNum(ip.Unmap())); err != nil {
					return nil, err
				}
				continue
			}
			if !resolve {
				if !validHost(f) {
					return nil, fmt.Errorf("%q is not an address or a host name", f)
				}
				if err := add(0); err != nil { // counts as one address
					return nil, err
				}
				continue
			}
			ip, err := ResolveIPv4(ctx, f)
			if err != nil {
				return nil, err
			}
			if err := add(ipNum(ip)); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func isRange(f string) bool {
	a, _, _ := strings.Cut(f, "-")
	_, err := netip.ParseAddr(a)
	return err == nil
}

// validHost reports whether s looks like a host name or an address, and so
// is safe to hand to other programs.
func validHost(s string) bool {
	if s == "" || len(s) > 253 || s[0] == '-' {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_', r == ':':
		default:
			return false
		}
	}
	return true
}

// ValidHost reports whether s is a host name or an address.
func ValidHost(s string) bool { return validHost(s) }

// ResolveIPv4 returns the IPv4 address of a host name or an address.
func ResolveIPv4(ctx context.Context, host string) (netip.Addr, error) {
	host = strings.TrimSpace(host)
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
		return netip.Addr{}, fmt.Errorf("%s is not an IPv4 address", host)
	}
	if !validHost(host) {
		return netip.Addr{}, fmt.Errorf("%q is not a host name", host)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("cannot resolve %s: %w", host, simplifyErr(err))
	}
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip.To4()); ok {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s has no IPv4 address", host)
}

// simplifyErr drops the wrapping a net error carries around its cause.
func simplifyErr(err error) error {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		if dns.IsNotFound {
			return errors.New("no such host")
		}
		if dns.IsTimeout {
			return errors.New("the lookup timed out")
		}
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Err
	}
	return err
}

// SubnetInfo is what a subnet calculator shows for a network.
type SubnetInfo struct {
	CIDR       string `json:"cidr"`
	Network    string `json:"network"`
	Broadcast  string `json:"broadcast"`
	Netmask    string `json:"netmask"`
	Wildcard   string `json:"wildcard"`
	FirstHost  string `json:"firstHost"`
	LastHost   string `json:"lastHost"`
	Hosts      int    `json:"hosts"`
	Addresses  int    `json:"addresses"`
	Prefix     int    `json:"prefix"`
	Class      string `json:"class"`
	Scope      string `json:"scope"`
	BinaryMask string `json:"binaryMask"`
	BinaryIP   string `json:"binaryIp"`
	IP         string `json:"ip"`
	Hex        string `json:"hex"`
	Decimal    uint32 `json:"decimal"`
	ReverseDNS string `json:"reverseDns"`
}

// SubnetCalc describes the network of "address/prefix" or "address mask".
func SubnetCalc(spec string) (SubnetInfo, error) {
	spec = strings.TrimSpace(spec)
	var ip netip.Addr
	bits := 32
	if a, b, ok := strings.Cut(strings.ReplaceAll(spec, " ", "/"), "/"); ok {
		var err error
		if ip, err = netip.ParseAddr(a); err != nil || !ip.Is4() {
			return SubnetInfo{}, fmt.Errorf("%q is not an IPv4 address", a)
		}
		if n, err := strconv.Atoi(b); err == nil {
			bits = n
		} else if m, err := netip.ParseAddr(b); err == nil && m.Is4() {
			ones, size := net.IPMask(m.AsSlice()).Size()
			if size == 0 {
				return SubnetInfo{}, fmt.Errorf("%q is not a netmask", b)
			}
			bits = ones
		} else {
			return SubnetInfo{}, fmt.Errorf("%q is not a prefix length or a netmask", b)
		}
	} else {
		var err error
		if ip, err = netip.ParseAddr(spec); err != nil || !ip.Is4() {
			return SubnetInfo{}, errors.New("enter an address and a prefix, as 192.168.1.10/24")
		}
	}
	if bits < 0 || bits > 32 {
		return SubnetInfo{}, errors.New("the prefix length is between 0 and 32")
	}
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	n := ipNum(ip)
	network, broadcast := n&mask, n|^mask
	first, last := network, broadcast
	total := int(uint64(1) << (32 - bits))
	hosts := total
	if bits <= 30 {
		first, last, hosts = network+1, broadcast-1, total-2
	}
	bin := func(v uint32) string {
		s := fmt.Sprintf("%032b", v)
		return s[0:8] + "." + s[8:16] + "." + s[16:24] + "." + s[24:32]
	}
	o := ip.As4()
	class := "E"
	switch {
	case o[0] < 128:
		class = "A"
	case o[0] < 192:
		class = "B"
	case o[0] < 224:
		class = "C"
	case o[0] < 240:
		class = "D (multicast)"
	}
	scope := "Public"
	switch {
	case ip.IsPrivate():
		scope = "Private (RFC 1918)"
	case ip.IsLoopback():
		scope = "Loopback"
	case ip.IsLinkLocalUnicast():
		scope = "Link-local (APIPA)"
	case ip.IsMulticast():
		scope = "Multicast"
	case o[0] == 100 && o[1]&0xC0 == 64:
		scope = "Carrier-grade NAT (RFC 6598)"
	case o[0] == 0 || o[0] >= 240:
		scope = "Reserved"
	}
	return SubnetInfo{
		CIDR:       fmt.Sprintf("%s/%d", numIP(network), bits),
		Network:    numIP(network).String(),
		Broadcast:  numIP(broadcast).String(),
		Netmask:    numIP(mask).String(),
		Wildcard:   numIP(^mask).String(),
		FirstHost:  numIP(first).String(),
		LastHost:   numIP(last).String(),
		Hosts:      hosts,
		Addresses:  total,
		Prefix:     bits,
		Class:      class,
		Scope:      scope,
		BinaryMask: bin(mask),
		BinaryIP:   bin(n),
		IP:         ip.String(),
		Hex:        fmt.Sprintf("0x%08X", n),
		Decimal:    n,
		ReverseDNS: fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", o[3], o[2], o[1], o[0]),
	}, nil
}

//go:build windows

package engine

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	procSendARP         = iphlpapi.NewProc("SendARP")
	procGetIpNetTable   = iphlpapi.NewProc("GetIpNetTable")
)

// IP_OPTION_INFORMATION and ICMP_ECHO_REPLY of ipexport.h.
type ipOptionInformation struct {
	TTL         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

const (
	ipSuccess             = 0
	ipDestNetUnreachable  = 11002
	ipDestHostUnreachable = 11003
	ipReqTimedOut         = 11010
	ipTTLExpiredTransit   = 11013
)

// addrU32 is an address as the IPAddr the IP helper takes: its bytes in
// network order, read as the machine reads a uint32.
func addrU32(ip netip.Addr) uint32 {
	b := ip.As4()
	return *(*uint32)(unsafe.Pointer(&b[0]))
}

func u32Addr(v uint32) netip.Addr {
	var b [4]byte
	*(*uint32)(unsafe.Pointer(&b[0])) = v
	return netip.AddrFrom4(b)
}

// pingOnce sends one ICMP echo request through the IP helper, which needs
// no administrator rights. A ttl above 0 limits the hops, for traceroute.
func pingOnce(ip netip.Addr, timeout time.Duration, ttl, size int) PingResult {
	res := PingResult{}
	h, _, err := procIcmpCreateFile.Call()
	if h == 0 || windows.Handle(h) == windows.InvalidHandle {
		res.Error = "cannot open ICMP: " + err.Error()
		return res
	}
	defer procIcmpCloseHandle.Call(h)

	size = min(max(size, 0), 1400)
	data := make([]byte, max(size, 1))
	for i := range data {
		data[i] = byte('a' + i%23)
	}
	reply := make([]byte, int(unsafe.Sizeof(icmpEchoReply{}))+len(data)+64)
	var opts *ipOptionInformation
	if ttl > 0 {
		opts = &ipOptionInformation{TTL: uint8(min(ttl, 255))}
	}
	ms := max(timeout.Milliseconds(), 1)
	start := time.Now()
	n, _, _ := procIcmpSendEcho.Call(h, uintptr(addrU32(ip)),
		uintptr(unsafe.Pointer(&data[0])), uintptr(size),
		uintptr(unsafe.Pointer(opts)),
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(ms))
	elapsed := time.Since(start)
	if n == 0 {
		res.Error = "timed out"
		return res
	}
	r := (*icmpEchoReply)(unsafe.Pointer(&reply[0]))
	res.From = u32Addr(r.Address).String()
	res.TTL = int(r.Options.TTL)
	res.RTT = elapsed
	// The helper counts whole milliseconds; the clock is finer, but
	// includes the time the reply waited for this thread.
	if rt := time.Duration(r.RoundTripTime) * time.Millisecond; rt > 0 && elapsed > rt+2*time.Millisecond {
		res.RTT = rt
	}
	switch r.Status {
	case ipSuccess:
		res.OK = true
	case ipTTLExpiredTransit:
		res.Expired = true
	case ipReqTimedOut:
		res.Error = "timed out"
	case ipDestHostUnreachable:
		res.Error = "host unreachable"
	case ipDestNetUnreachable:
		res.Error = "network unreachable"
	default:
		res.Error = "no reply"
	}
	return res
}

// arpResolve asks the local segment who has ip and returns the answer's
// MAC address. It waits about three seconds for an address nobody has.
func arpResolve(ip, src netip.Addr) (string, bool) {
	var mac [8]byte
	n := uint32(len(mac))
	var s uintptr
	if src.IsValid() {
		s = uintptr(addrU32(src))
	}
	r, _, _ := procSendARP.Call(uintptr(addrU32(ip)), s, uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&n)))
	if r != 0 || n < 6 {
		return "", false
	}
	if mac == [8]byte{} {
		return "", false
	}
	return FormatMAC(mac[:6]), true
}

// arpTable reads the system's neighbor cache.
func arpTable() ([]ARPEntry, error) {
	var size uint32
	procGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size+1024)
	size = uint32(len(buf))
	r, _, _ := procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1)
	if r != 0 {
		return nil, errors.New("cannot read the ARP table")
	}
	// MIB_IPNETTABLE: a count, then MIB_IPNETROW rows of 24 bytes.
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	var out []ARPEntry
	for i := 0; i < count; i++ {
		row := buf[4+i*24:]
		if len(row) < 24 {
			break
		}
		index := binary.LittleEndian.Uint32(row[0:4])
		alen := binary.LittleEndian.Uint32(row[4:8])
		typ := binary.LittleEndian.Uint32(row[20:24])
		var a [4]byte
		copy(a[:], row[16:20])
		ip := netip.AddrFrom4(a)
		if alen < 6 || typ == 2 || ip.IsMulticast() { // 2: invalid
			continue
		}
		mac := FormatMAC(row[8:14])
		if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
			continue
		}
		kind := "dynamic"
		if typ == 4 {
			kind = "static"
		}
		out = append(out, ARPEntry{IP: ip.String(), MAC: mac, Type: kind, Interface: int(index)})
	}
	return out, nil
}

func listInterfaces() ([]Interface, error) {
	size := uint32(16 * 1024)
	var buf []byte
	for range 4 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_INCLUDE_PREFIX|windows.GAA_FLAG_INCLUDE_GATEWAYS, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, err
		}
	}
	var out []Interface
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		it := Interface{
			Name:        windows.UTF16PtrToString(a.FriendlyName),
			Description: windows.UTF16PtrToString(a.Description),
			Up:          a.OperStatus == windows.IfOperStatusUp,
			MTU:         int(a.Mtu),
			Index:       int(a.IfIndex),
			metric:      a.Ipv4Metric,
		}
		if n := a.PhysicalAddressLength; n >= 6 && n <= uint32(len(a.PhysicalAddress)) {
			it.MAC = FormatMAC(a.PhysicalAddress[:n])
		}
		if a.TransmitLinkSpeed > 0 && a.TransmitLinkSpeed < 1<<62 {
			it.SpeedMbps = int(a.TransmitLinkSpeed / 1_000_000)
		}
		switch a.IfType {
		case windows.IF_TYPE_SOFTWARE_LOOPBACK:
			it.Type = "loopback"
		case windows.IF_TYPE_IEEE80211:
			it.Type = "wifi"
		case windows.IF_TYPE_ETHERNET_CSMACD:
			it.Type = "ethernet"
		default:
			it.Type = "other"
		}
		if t := guessIfaceType(it.Name + " " + it.Description); t == "virtual" {
			it.Type = t
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip, ok := netip.AddrFromSlice(u.Address.IP())
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.Is4() {
				if it.IP == "" {
					it.IP, it.Prefix = ip.String(), int(u.OnLinkPrefixLength)
				}
			} else {
				it.IPv6 = append(it.IPv6, ip.String())
			}
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := netip.AddrFromSlice(g.Address.IP()); ok && ip.Unmap().Is4() && it.Gateway == "" {
				it.Gateway = ip.Unmap().String()
			}
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip, ok := netip.AddrFromSlice(d.Address.IP()); ok {
				// Site-local IPv6 placeholders Windows lists for adapters without DNS.
				if s := ip.Unmap().String(); len(s) < 4 || s[:4] != "fec0" {
					it.DNS = append(it.DNS, s)
				}
			}
		}
		if a.Dhcpv4Server.Sockaddr != nil {
			if ip, ok := netip.AddrFromSlice(a.Dhcpv4Server.IP()); ok && ip.Unmap().Is4() {
				it.DHCPServer = ip.Unmap().String()
			}
		}
		out = append(out, it)
	}
	return out, nil
}

// windowsSelfName names the Windows release this machine runs.
func windowsSelfName() string {
	v := windows.RtlGetVersion()
	if name := windowsName(int(v.MajorVersion), int(v.MinorVersion), int(v.BuildNumber)); name != "" {
		return name
	}
	return "Windows"
}

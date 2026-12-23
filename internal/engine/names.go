package engine

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"
)

// reverseDNS asks the system's resolver for the name of an address.
func reverseDNS(ctx context.Context, ip netip.Addr, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	name := strings.TrimSuffix(names[0], ".")
	if name == ip.String() {
		return ""
	}
	return name
}

// The NetBIOS node status request for the wildcard name "*".
var nbstatQuery = append(append([]byte{
	0x4e, 0x53, // transaction ID
	0x00, 0x00, // flags: a query
	0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // one question
	0x20, 'C', 'K'}, []byte(strings.Repeat("A", 30))...),
	0x00,       // end of the name
	0x00, 0x21, // NBSTAT
	0x00, 0x01, // IN
)

// netbiosStatus asks a host for its NetBIOS names, which Windows machines
// and Samba servers answer with their computer name, workgroup and MAC.
func netbiosStatus(ctx context.Context, ip netip.Addr, timeout time.Duration) *NetBIOSInfo {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.WriteToUDPAddrPort(nbstatQuery, netip.AddrPortFrom(ip, 137)); err != nil {
		return nil
	}
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return nil
		}
		if from.Addr().Unmap() != ip {
			continue
		}
		return parseNBStat(buf[:n])
	}
}

func parseNBStat(b []byte) *NetBIOSInfo {
	// The header, the echoed name (34 bytes), type, class, TTL and length.
	const namesAt = 12 + 34 + 2 + 2 + 4 + 2
	if len(b) < namesAt+1 || b[0] != 0x4e || b[1] != 0x53 {
		return nil
	}
	count := int(b[namesAt])
	off := namesAt + 1
	info := &NetBIOSInfo{}
	for i := 0; i < count; i++ {
		if off+18 > len(b) {
			break
		}
		name := strings.TrimRight(string(b[off:off+15]), " \x00")
		suffix := b[off+15]
		group := b[off+16]&0x80 != 0
		off += 18
		if !printable(name) {
			continue
		}
		switch {
		case suffix == 0x00 && !group && info.Name == "":
			info.Name = name
		case suffix == 0x00 && group && info.Workgroup == "":
			info.Workgroup = name
		case suffix == 0x20 && !group:
			info.FileServer = true
			if info.Name == "" {
				info.Name = name
			}
		}
	}
	if off+6 <= len(b) {
		if mac := FormatMAC(b[off : off+6]); mac != "00:00:00:00:00:00" {
			info.MAC = mac
		}
	}
	if info.Name == "" && info.Workgroup == "" {
		return nil
	}
	return info
}

func printable(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\uFFFD' {
			return false
		}
	}
	return true
}

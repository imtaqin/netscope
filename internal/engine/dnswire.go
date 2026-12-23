package engine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// A small DNS codec, shared by the mDNS browser and the DNS lookup tool.
// It reads names as they are on the wire, so the instance names of mDNS
// services, which hold spaces and dots, come through.

const (
	dnsA     = 1
	dnsNS    = 2
	dnsCNAME = 5
	dnsSOA   = 6
	dnsPTR   = 12
	dnsMX    = 15
	dnsTXT   = 16
	dnsAAAA  = 28
	dnsSRV   = 33
	dnsCAA   = 257
	dnsANY   = 255
)

var dnsTypeNames = map[uint16]string{
	dnsA: "A", dnsNS: "NS", dnsCNAME: "CNAME", dnsSOA: "SOA", dnsPTR: "PTR", dnsMX: "MX",
	dnsTXT: "TXT", dnsAAAA: "AAAA", dnsSRV: "SRV", dnsCAA: "CAA", 47: "NSEC", 43: "DS", 48: "DNSKEY", 46: "RRSIG", 65: "HTTPS", 64: "SVCB", 13: "HINFO",
}

func dnsTypeByName(name string) (uint16, bool) {
	name = strings.ToUpper(strings.TrimSpace(name))
	for t, n := range dnsTypeNames {
		if n == name {
			return t, true
		}
	}
	return 0, false
}

type dnsRR struct {
	Name     string
	Type     uint16
	Class    uint16
	TTL      uint32
	Target   string // NS, CNAME, PTR, MX and SRV
	Priority uint16 // MX and SRV
	Weight   uint16
	Port     uint16
	Text     []string // TXT; the fields of SOA and CAA
	IP       netip.Addr
}

// Value is the record's data as tools print it.
func (r dnsRR) Value() string {
	switch r.Type {
	case dnsA, dnsAAAA:
		return r.IP.String()
	case dnsNS, dnsCNAME, dnsPTR:
		return r.Target
	case dnsMX:
		return fmt.Sprintf("%d %s", r.Priority, r.Target)
	case dnsSRV:
		return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, r.Target)
	case dnsTXT:
		return `"` + strings.Join(r.Text, `" "`) + `"`
	}
	return strings.Join(r.Text, " ")
}

type dnsMsg struct {
	ID        uint16
	Flags     uint16
	Answers   []dnsRR
	Authority []dnsRR
	Extra     []dnsRR
}

func (m dnsMsg) rcode() int      { return int(m.Flags & 0xF) }
func (m dnsMsg) truncated() bool { return m.Flags&0x0200 != 0 }
func (m dnsMsg) response() bool  { return m.Flags&0x8000 != 0 }

type dnsQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

// buildDNSQuery packs a query. rd asks for recursion, which DNS servers
// want and mDNS responders ignore.
func buildDNSQuery(id uint16, rd bool, qs ...dnsQuestion) ([]byte, error) {
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b[0:], id)
	if rd {
		binary.BigEndian.PutUint16(b[2:], 0x0100)
	}
	binary.BigEndian.PutUint16(b[4:], uint16(len(qs)))
	for _, q := range qs {
		for _, label := range strings.Split(strings.TrimSuffix(q.Name, "."), ".") {
			if label == "" {
				continue
			}
			if len(label) > 63 {
				return nil, errors.New("a label of the name is too long")
			}
			b = append(b, byte(len(label)))
			b = append(b, label...)
		}
		b = append(b, 0)
		b = binary.BigEndian.AppendUint16(b, q.Type)
		b = binary.BigEndian.AppendUint16(b, q.Class)
	}
	return b, nil
}

var errDNSShort = errors.New("malformed DNS message")

// readDNSName reads the name at off, following compression pointers, and
// returns it without the final dot and the offset after it.
func readDNSName(b []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	for hops := 0; ; {
		if off >= len(b) {
			return "", 0, errDNSShort
		}
		n := int(b[off])
		switch {
		case n == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(labels, "."), end, nil
		case n&0xC0 == 0xC0:
			if off+1 >= len(b) {
				return "", 0, errDNSShort
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3FFF)
			if hops++; hops > 32 {
				return "", 0, errDNSShort
			}
		case n&0xC0 != 0:
			return "", 0, errDNSShort
		default:
			if off+1+n > len(b) {
				return "", 0, errDNSShort
			}
			labels = append(labels, string(b[off+1:off+1+n]))
			off += 1 + n
		}
	}
}

func parseDNS(b []byte) (dnsMsg, error) {
	var m dnsMsg
	if len(b) < 12 {
		return m, errDNSShort
	}
	m.ID = binary.BigEndian.Uint16(b[0:])
	m.Flags = binary.BigEndian.Uint16(b[2:])
	qd := int(binary.BigEndian.Uint16(b[4:]))
	counts := [3]int{int(binary.BigEndian.Uint16(b[6:])), int(binary.BigEndian.Uint16(b[8:])), int(binary.BigEndian.Uint16(b[10:]))}
	off := 12
	for range qd {
		_, next, err := readDNSName(b, off)
		if err != nil {
			return m, err
		}
		off = next + 4
	}
	for section, count := range counts {
		for range count {
			name, next, err := readDNSName(b, off)
			if err != nil || next+10 > len(b) {
				return m, errDNSShort // keep what was read so far
			}
			rr := dnsRR{
				Name:  name,
				Type:  binary.BigEndian.Uint16(b[next:]),
				Class: binary.BigEndian.Uint16(b[next+2:]) &^ 0x8000, // mDNS's cache-flush bit
				TTL:   binary.BigEndian.Uint32(b[next+4:]),
			}
			rdlen := int(binary.BigEndian.Uint16(b[next+8:]))
			rd := next + 10
			if rd+rdlen > len(b) {
				return m, errDNSShort
			}
			data := b[rd : rd+rdlen]
			switch rr.Type {
			case dnsA:
				if rdlen == 4 {
					rr.IP = netip.AddrFrom4([4]byte(data))
				}
			case dnsAAAA:
				if rdlen == 16 {
					rr.IP = netip.AddrFrom16([16]byte(data))
				}
			case dnsNS, dnsCNAME, dnsPTR:
				rr.Target, _, _ = readDNSName(b, rd)
			case dnsMX:
				if rdlen >= 3 {
					rr.Priority = binary.BigEndian.Uint16(data)
					rr.Target, _, _ = readDNSName(b, rd+2)
				}
			case dnsSRV:
				if rdlen >= 7 {
					rr.Priority = binary.BigEndian.Uint16(data)
					rr.Weight = binary.BigEndian.Uint16(data[2:])
					rr.Port = binary.BigEndian.Uint16(data[4:])
					rr.Target, _, _ = readDNSName(b, rd+6)
				}
			case dnsTXT:
				for i := 0; i < len(data); {
					n := int(data[i])
					if i+1+n > len(data) {
						break
					}
					rr.Text = append(rr.Text, string(data[i+1:i+1+n]))
					i += 1 + n
				}
			case dnsSOA:
				mname, o1, e1 := readDNSName(b, rd)
				if e1 == nil {
					rname, o2, e2 := readDNSName(b, o1)
					if e2 == nil && o2+20 <= len(b) {
						rr.Text = []string{mname, rname,
							fmt.Sprint(binary.BigEndian.Uint32(b[o2:])), fmt.Sprint(binary.BigEndian.Uint32(b[o2+4:])),
							fmt.Sprint(binary.BigEndian.Uint32(b[o2+8:])), fmt.Sprint(binary.BigEndian.Uint32(b[o2+12:])),
							fmt.Sprint(binary.BigEndian.Uint32(b[o2+16:]))}
					}
				}
			case dnsCAA:
				if rdlen >= 2 && 2+int(data[1]) <= rdlen {
					tag := string(data[2 : 2+int(data[1])])
					rr.Text = []string{fmt.Sprint(data[0]), tag, `"` + string(data[2+int(data[1]):]) + `"`}
				}
			default:
				rr.Text = []string{fmt.Sprintf("\\# %d %x", rdlen, data)}
			}
			switch section {
			case 0:
				m.Answers = append(m.Answers, rr)
			case 1:
				m.Authority = append(m.Authority, rr)
			default:
				m.Extra = append(m.Extra, rr)
			}
			off = rd + rdlen
		}
	}
	return m, nil
}

// reverseName is the name whose PTR record names an address.
func reverseName(ip netip.Addr) string {
	if ip.Is4() {
		o := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", o[3], o[2], o[1], o[0])
	}
	const hex = "0123456789abcdef"
	o := ip.As16()
	var sb strings.Builder
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hex[o[i]&15])
		sb.WriteByte('.')
		sb.WriteByte(hex[o[i]>>4])
		sb.WriteByte('.')
	}
	return sb.String() + "ip6.arpa"
}

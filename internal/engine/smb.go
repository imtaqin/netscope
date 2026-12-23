package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
	"unicode/utf16"
)

// smbProbe negotiates SMB2 with a host and starts an NTLM sign-in without
// credentials. The server's challenge names the computer and its domain
// and, on Windows, carries the exact version and build of the system:
// the most reliable OS evidence a scan gets without privileges.
func smbProbe(ctx context.Context, ip netip.Addr, timeout time.Duration) *SMBInfo {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(ip, 445).String())
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout + time.Second))

	// NEGOTIATE: dialects 2.0.2 to 3.0.2. 3.1.1 would need negotiate
	// contexts, and tells nothing more.
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	neg := make([]byte, 36, 36+2*len(dialects))
	binary.LittleEndian.PutUint16(neg[0:], 36)
	binary.LittleEndian.PutUint16(neg[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(neg[4:], 1) // signing enabled
	copy(neg[12:28], "NetScopeScanner!")      // the client GUID
	for _, dl := range dialects {
		neg = binary.LittleEndian.AppendUint16(neg, dl)
	}
	resp, err := smbRoundTrip(conn, 0, 0, neg)
	if err != nil || len(resp) < 64+64 {
		return nil
	}
	body := resp[64:]
	info := &SMBInfo{}
	switch dl := binary.LittleEndian.Uint16(body[4:]); dl {
	case 0x0202:
		info.Dialect = "2.0.2"
	case 0x0210:
		info.Dialect = "2.1"
	case 0x0300:
		info.Dialect = "3.0"
	case 0x0302:
		info.Dialect = "3.0.2"
	case 0x0311:
		info.Dialect = "3.1.1"
	default:
		info.Dialect = fmt.Sprintf("0x%04x", dl)
	}
	info.SigningRequired = binary.LittleEndian.Uint16(body[2:])&2 != 0
	if ft := binary.LittleEndian.Uint64(body[40:]); ft > 0 {
		info.SystemTime = filetime(ft).UTC().Format(time.RFC3339)
	}

	// SESSION_SETUP with an NTLMSSP negotiate token inside SPNEGO.
	ntlm := make([]byte, 40)
	copy(ntlm, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(ntlm[8:], 1)
	// Unicode, OEM, request target, NTLM, always sign, extended session
	// security, target info, version, 128 and 56 bit.
	binary.LittleEndian.PutUint32(ntlm[12:], 0xA2888207)
	copy(ntlm[32:], []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15}) // version 10.0.19041, NTLM revision 15
	token := spnegoInit(ntlm)
	setup := make([]byte, 24, 24+len(token))
	binary.LittleEndian.PutUint16(setup[0:], 25)
	setup[3] = 1                                                  // signing enabled
	binary.LittleEndian.PutUint16(setup[12:], 64+24)              // where the token starts
	binary.LittleEndian.PutUint16(setup[14:], uint16(len(token))) // and its length
	setup = append(setup, token...)
	resp, err = smbRoundTrip(conn, 1, 1, setup)
	if err != nil {
		return info
	}
	i := bytes.Index(resp, []byte("NTLMSSP\x00"))
	if i < 0 {
		return info
	}
	ch := resp[i:]
	if len(ch) < 56 || binary.LittleEndian.Uint32(ch[8:]) != 2 {
		return info
	}
	flags := binary.LittleEndian.Uint32(ch[20:])
	if flags&0x02000000 != 0 { // the version is present
		major, minor := ch[48], ch[49]
		build := binary.LittleEndian.Uint16(ch[50:])
		info.OSVersion = fmt.Sprintf("%d.%d.%d", major, minor, build)
		info.OSName = windowsName(int(major), int(minor), int(build))
	}
	tiLen := int(binary.LittleEndian.Uint16(ch[40:]))
	tiOff := int(binary.LittleEndian.Uint32(ch[44:]))
	if tiOff > 0 && tiOff+tiLen <= len(ch) {
		av := ch[tiOff : tiOff+tiLen]
		for len(av) >= 4 {
			id := binary.LittleEndian.Uint16(av)
			n := int(binary.LittleEndian.Uint16(av[2:]))
			if id == 0 || 4+n > len(av) {
				break
			}
			val := utf16String(av[4 : 4+n])
			switch id {
			case 1:
				info.ComputerName = val
			case 2:
				info.Domain = val
			case 3:
				info.DNSName = val
			case 4:
				info.DNSDomain = val
			}
			av = av[4+n:]
		}
	}
	return info
}

// smbRoundTrip sends one SMB2 request and returns the response, header
// included.
func smbRoundTrip(conn net.Conn, command uint16, messageID uint64, body []byte) ([]byte, error) {
	pkt := make([]byte, 4+64, 4+64+len(body))
	hdr := pkt[4:]
	copy(hdr, "\xfeSMB")
	binary.LittleEndian.PutUint16(hdr[4:], 64)
	binary.LittleEndian.PutUint16(hdr[12:], command)
	binary.LittleEndian.PutUint16(hdr[14:], 1) // credits asked for
	binary.LittleEndian.PutUint64(hdr[24:], messageID)
	pkt = append(pkt, body...)
	binary.BigEndian.PutUint32(pkt[0:], uint32(len(pkt)-4)) // the NetBIOS session header
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(lenBuf[:]) & 0xFFFFFF)
	if n < 64 || n > 1<<20 {
		return nil, io.ErrUnexpectedEOF
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(resp, []byte("\xfeSMB")) {
		return nil, io.ErrUnexpectedEOF
	}
	return resp, nil
}

// spnegoInit wraps an NTLMSSP token in a SPNEGO NegTokenInit.
func spnegoInit(ntlm []byte) []byte {
	der := func(tag byte, content ...[]byte) []byte {
		body := bytes.Join(content, nil)
		out := []byte{tag}
		switch n := len(body); {
		case n < 128:
			out = append(out, byte(n))
		case n < 256:
			out = append(out, 0x81, byte(n))
		default:
			out = append(out, 0x82, byte(n>>8), byte(n))
		}
		return append(out, body...)
	}
	spnegoOID := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	ntlmOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	mechTypes := der(0xa0, der(0x30, ntlmOID))
	mechToken := der(0xa2, der(0x04, ntlm))
	return der(0x60, spnegoOID, der(0xa0, der(0x30, mechTypes, mechToken)))
}

func utf16String(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// filetime converts a Windows FILETIME, 100 ns ticks since 1601.
func filetime(ft uint64) time.Time {
	const epochDiff = 116444736000000000
	if ft < epochDiff {
		return time.Time{}
	}
	return time.Unix(0, int64(ft-epochDiff)*100)
}

// windowsName names the Windows release of an NT version and build.
func windowsName(major, minor, build int) string {
	switch {
	case major == 10 && build >= 26100:
		return "Windows 11 24H2+ / Server 2025"
	case major == 10 && build >= 22000:
		return "Windows 11"
	case major == 10 && build == 20348:
		return "Windows Server 2022"
	case major == 10 && build == 17763:
		return "Windows 10 1809 / Server 2019"
	case major == 10 && build == 14393:
		return "Windows 10 1607 / Server 2016"
	case major == 10 && build >= 10240:
		return "Windows 10"
	case major == 6 && minor == 3:
		return "Windows 8.1 / Server 2012 R2"
	case major == 6 && minor == 2:
		return "Windows 8 / Server 2012"
	case major == 6 && minor == 1 && build >= 7600:
		return "Windows 7 / Server 2008 R2"
	case major == 6 && minor == 0 && build >= 6000:
		return "Windows Vista / Server 2008"
	case major == 5 && minor == 2:
		return "Windows Server 2003"
	case major == 5 && minor == 1:
		return "Windows XP"
	case major == 5:
		return "Windows 2000"
	}
	// Samba and other servers answer a made-up version, as 6.1 build 0.
	return ""
}

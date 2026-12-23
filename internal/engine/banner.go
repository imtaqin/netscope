package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"html"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Ports that speak TLS from the first byte.
var tlsPorts = map[int]bool{
	443: true, 465: true, 563: true, 636: true, 853: true, 989: true, 990: true, 992: true, 993: true, 995: true,
	981: true, 1443: true, 2083: true, 2087: true, 2096: true, 2376: true, 2484: true, 3269: true, 4343: true, 4443: true,
	5061: true, 5223: true, 5986: true, 6443: true, 6697: true, 7443: true, 8002: true, 8006: true, 8009: true, 8443: true,
	8729: true, 8883: true, 9443: true, 10250: true, 16993: true, 55443: true,
}

// Ports that answer HTTP: no point waiting for a greeting there.
var httpPorts = map[int]bool{
	80: true, 81: true, 82: true, 83: true, 88: false, 591: true, 631: true, 808: true, 880: true, 1400: true, 2082: true,
	2086: true, 2095: true, 3000: true, 3001: true, 3128: true, 4040: true, 4200: true, 4848: true, 5000: true, 5001: true,
	5080: true, 5357: true, 5480: true, 5601: true, 5800: true, 5984: true, 5985: true, 7000: true, 7001: true, 7547: true,
	8000: true, 8001: true, 8008: true, 8010: true, 8020: true, 8060: true, 8069: true, 8080: true, 8081: true, 8082: true,
	8083: true, 8086: true, 8088: true, 8089: true, 8090: true, 8096: true, 8112: true, 8123: true, 8126: true, 8181: true,
	8200: true, 8384: true, 8500: true, 8800: true, 8880: true, 8888: true, 9000: true, 9080: true, 9090: true, 9091: true,
	9117: true, 9200: true, 9981: true, 10000: true, 10243: true, 15672: true, 16992: true, 18080: true, 28017: true,
	32400: true, 32469: true, 49152: true, 49153: true,
}

// Ports nothing is sent to: a printer prints what its raw port receives,
// and industrial controllers are best left alone.
var silentPorts = map[int]bool{
	515: true, 9100: true, 9101: true, 9102: true, 102: true, 502: true, 2404: true, 20000: true, 44818: true, 47808: true,
	9600: true, 62078: true, 135: true, 139: true, 445: true, 53: true,
}

// probeService connects to an open port and finds out what answers:
// the greeting of services that speak first, an HTTP response, a TLS
// certificate, or the reply to the probe of a service that needs one.
func probeService(ctx context.Context, ip netip.Addr, p *Port, timeout time.Duration) {
	timeout = max(timeout, 1200*time.Millisecond)
	if silentPorts[p.Port] {
		return
	}
	if tlsPorts[p.Port] {
		if probeTLS(ctx, ip, p, timeout) {
			return
		}
	}
	conn, _, err := dialPort(ctx, ip, p.Port, timeout)
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	// A probe of the service's own, where one is known.
	if probe, ok := servicePayloads[p.Port]; ok {
		conn.SetDeadline(time.Now().Add(timeout))
		conn.Write(probe)
		data := readSome(conn, 4096, timeout)
		if len(data) > 0 {
			identify(p, data)
			return
		}
		return
	}

	var data []byte
	if !httpPorts[p.Port] {
		// Services that speak first do so at once.
		data = readSome(conn, 4096, 900*time.Millisecond)
	}
	if len(data) > 0 {
		identify(p, data)
		return
	}
	// Nothing came: ask as a browser would.
	conn.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (compatible; NetScope)\r\nAccept: */*\r\nConnection: close\r\n\r\n", ip)
	data = readSome(conn, 48<<10, timeout)
	switch {
	case bytes.HasPrefix(data, []byte("HTTP/")):
		parseHTTP(p, data)
		if p.Service == "" || strings.HasPrefix(p.Service, "http") || httpPorts[p.Port] {
			p.Service = "http"
		}
	case len(data) > 0:
		identify(p, data)
	default:
		// Silent or reset: perhaps TLS on a port of its own.
		if !tlsPorts[p.Port] {
			probeTLS(ctx, ip, p, timeout)
		}
	}
}

// servicePayloads are the first bytes that make a service identify itself.
var servicePayloads = map[int][]byte{
	// X.224 connection request, asking for TLS or CredSSP.
	3389: {0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00},
	// PostgreSQL SSLRequest.
	5432: {0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f},
	6379: []byte("INFO server\r\n"),
	// MQTT 3.1.1 CONNECT with the client ID "netscp".
	1883: {0x10, 0x12, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x3c, 0x00, 0x06, 'n', 'e', 't', 's', 'c', 'p'},
	554:  []byte("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: NetScope\r\n\r\n"),
	8554: []byte("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: NetScope\r\n\r\n"),
	// memcached
	11211: []byte("version\r\n"),
}

// readSome reads what arrives within wait, up to limit bytes. It returns
// early once a short answer has stopped coming.
func readSome(conn net.Conn, limit int, wait time.Duration) []byte {
	var out []byte
	buf := make([]byte, 8192)
	deadline := time.Now().Add(wait)
	conn.SetReadDeadline(deadline)
	for len(out) < limit {
		n, err := conn.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			break
		}
		// After the first bytes, give the rest a moment only.
		if next := time.Now().Add(350 * time.Millisecond); next.Before(deadline) {
			conn.SetReadDeadline(next)
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func probeTLS(ctx context.Context, ip netip.Addr, p *Port, timeout time.Duration) bool {
	conn, _, err := dialPort(ctx, ip, p.Port, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(timeout))
	// The certificate is read, not trusted: nothing secret is sent.
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if err := tc.Handshake(); err != nil {
		return false
	}
	state := tc.ConnectionState()
	p.TLS = tlsInfo(state)
	if p.Service == "" || p.Service == "http" || strings.HasPrefix(p.Service, "http-") {
		p.Service = "https"
	}
	if p.Port == 8883 || p.Port == 993 || p.Port == 995 || p.Port == 465 || p.Port == 636 || p.Port == 853 {
		return true
	}
	tc.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (compatible; NetScope)\r\nAccept: */*\r\nConnection: close\r\n\r\n", ip)
	data := readSome(tc, 48<<10, timeout)
	if bytes.HasPrefix(data, []byte("HTTP/")) {
		parseHTTP(p, data)
		if !strings.Contains(p.Service, "https") && tcpServices[p.Port] == "" {
			p.Service = "https"
		}
	} else if len(data) > 0 {
		identify(p, data)
	}
	return true
}

func tlsInfo(state tls.ConnectionState) *TLSInfo {
	info := &TLSInfo{Version: tls.VersionName(state.Version), Cipher: tls.CipherSuiteName(state.CipherSuite)}
	if len(state.PeerCertificates) == 0 {
		return info
	}
	fillCert(info, state.PeerCertificates[0])
	return info
}

func fillCert(info *TLSInfo, cert *x509.Certificate) {
	info.Subject = certName(cert.Subject.CommonName, cert.Subject.Organization)
	info.Issuer = certName(cert.Issuer.CommonName, cert.Issuer.Organization)
	info.SANs = append(info.SANs, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		info.SANs = append(info.SANs, ip.String())
	}
	if len(info.SANs) > 12 {
		info.SANs = append(info.SANs[:12], fmt.Sprintf("+%d more", len(info.SANs)-12))
	}
	info.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
	info.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	info.DaysLeft = int(time.Until(cert.NotAfter).Hours() / 24)
	info.Expired = time.Now().After(cert.NotAfter)
	info.SelfSigned = bytes.Equal(cert.RawIssuer, cert.RawSubject)
}

func certName(cn string, org []string) string {
	if cn != "" {
		return cn
	}
	if len(org) > 0 {
		return org[0]
	}
	return ""
}

var (
	reTitle     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reSSH       = regexp.MustCompile(`^SSH-([\d.]+)-([^\s]+)(?:\s+(.*))?`)
	reVersion   = regexp.MustCompile(`(\d+(?:\.\d+)+[\w.\-]*)`)
	reRedisVer  = regexp.MustCompile(`redis_version:([\d.]+)`)
	reProductV  = regexp.MustCompile(`^([A-Za-z][\w .\-+]*?)[/ _]v?(\d[\w.\-]*)`)
	reFTPServer = regexp.MustCompile(`(?i)(vsftpd|proftpd|pure-ftpd|filezilla server|microsoft ftp service|wu-ftpd|serv-u|bftpd|crushftp)[ /]*v?([\d.]*)`)
	reMailer    = regexp.MustCompile(`(?i)(postfix|exim|sendmail|microsoft esmtp|dovecot|courier|cyrus|hmailserver|zimbra|qmail|haraka|mailenable)[ /]*v?([\d.]*)`)
)

// parseHTTP reads the status line, the headers and the title of an HTTP
// response.
func parseHTTP(p *Port, data []byte) {
	head, body, _ := bytes.Cut(data, []byte("\r\n\r\n"))
	lines := strings.Split(string(head), "\r\n")
	info := &HTTPInfo{}
	if f := strings.Fields(lines[0]); len(f) >= 2 {
		info.Status, _ = strconv.Atoi(f[1])
	}
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = truncate(strings.TrimSpace(v), 160)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "server":
			info.Server = v
		case "x-powered-by":
			info.PoweredBy = v
		case "location":
			info.Location = v
		case "www-authenticate":
			if info.Auth == "" {
				info.Auth = v
			}
		}
	}
	if m := reTitle.FindSubmatch(body); m != nil {
		info.Title = truncate(strings.Join(strings.Fields(htmlUnescape(string(m[1]))), " "), 120)
	}
	p.HTTP = info
	p.Banner = sanitize(lines[0], 120)
	if info.Server != "" {
		p.Product, p.Version = splitProduct(info.Server)
	}
}

func htmlUnescape(s string) string { return html.UnescapeString(s) }

// splitProduct separates "nginx/1.24.0 (Ubuntu)" into nginx and 1.24.0.
func splitProduct(s string) (product, version string) {
	s = strings.TrimSpace(s)
	if m := reProductV.FindStringSubmatch(s); m != nil {
		return strings.TrimSpace(m[1]), m[2]
	}
	return truncate(s, 60), ""
}

// identify names the service that sent data.
func identify(p *Port, data []byte) {
	text := string(data)
	p.Banner = sanitize(text, 240)
	switch {
	case strings.HasPrefix(text, "SSH-"):
		p.Service = "ssh"
		line, _, _ := strings.Cut(text, "\n")
		if m := reSSH.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			soft := m[2]
			name, ver, _ := strings.Cut(soft, "_")
			p.Product, p.Version = name, ver
			if strings.HasPrefix(soft, "dropbear") {
				p.Product = "Dropbear sshd"
			}
			if m[3] != "" {
				p.Version = strings.TrimSpace(ver + " " + m[3])
			}
			p.Banner = sanitize(line, 160)
		}
	case strings.HasPrefix(text, "RFB "):
		p.Service, p.Product = "vnc", "VNC"
		if len(text) >= 11 {
			p.Version = "protocol " + strings.TrimLeft(text[4:7], "0") + "." + strings.TrimLeft(text[8:11], "0")
		}
	case strings.HasPrefix(text, "HTTP/"):
		parseHTTP(p, data)
		p.Service = "http"
	case strings.HasPrefix(text, "RTSP/"):
		p.Service = "rtsp"
		for _, line := range strings.Split(text, "\r\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "server") {
				p.Product, p.Version = splitProduct(v)
			}
		}
	case len(data) >= 11 && data[0] == 0x03 && data[1] == 0x00 && p.Port == 3389:
		p.Service, p.Product = "ms-wbt-server", "Microsoft Remote Desktop"
		p.Banner = "RDP"
		if len(data) >= 19 && data[11] == 0x02 {
			switch data[15] {
			case 0:
				p.Version = "standard RDP security"
			case 1:
				p.Version = "TLS"
			case 2, 8:
				p.Version = "network level authentication"
			}
		}
	case p.Port == 5432 && len(data) == 1 && (data[0] == 'S' || data[0] == 'N'):
		p.Service, p.Product = "postgresql", "PostgreSQL"
		p.Banner = map[byte]string{'S': "accepts TLS", 'N': "no TLS"}[data[0]]
	case strings.Contains(text, "redis_version") || strings.HasPrefix(text, "-NOAUTH") || strings.HasPrefix(text, "-DENIED"):
		p.Service, p.Product = "redis", "Redis"
		if m := reRedisVer.FindStringSubmatch(text); m != nil {
			p.Version = m[1]
			p.Banner = "no authentication"
		} else {
			p.Banner = "authentication required"
		}
	case len(data) >= 4 && data[0] == 0x20 && data[1] == 0x02:
		p.Service, p.Product = "mqtt", "MQTT broker"
		p.Banner = "connection accepted"
		if data[3] != 0 {
			p.Banner = fmt.Sprintf("connection refused (code %d)", data[3])
		}
	case strings.HasPrefix(text, "VERSION "):
		p.Service, p.Product = "memcached", "Memcached"
		p.Version = strings.TrimSpace(strings.TrimPrefix(text, "VERSION "))
	case len(data) > 5 && data[4] == 0x0a && data[3] == 0x00 && (p.Port == 3306 || bytes.Contains(data, []byte("mysql_native_password")) || bytes.Contains(data, []byte("caching_sha2_password"))):
		p.Service, p.Product = "mysql", "MySQL"
		if end := bytes.IndexByte(data[5:], 0); end > 0 {
			p.Version = sanitize(string(data[5:5+end]), 60)
			if strings.Contains(strings.ToLower(p.Version), "mariadb") {
				p.Product = "MariaDB"
			}
			p.Banner = p.Product + " " + p.Version
		}
	case len(data) > 5 && data[4] == 0xff && p.Port == 3306:
		p.Service, p.Product = "mysql", "MySQL"
		p.Banner = sanitize(string(data[7:]), 160)
	case strings.HasPrefix(text, "220") && (p.Port == 21 || p.Port == 2121 || strings.Contains(strings.ToLower(text), "ftp")):
		p.Service = "ftp"
		if m := reFTPServer.FindStringSubmatch(text); m != nil {
			p.Product, p.Version = m[1], m[2]
		}
	case strings.HasPrefix(text, "220"):
		p.Service = "smtp"
		if m := reMailer.FindStringSubmatch(text); m != nil {
			p.Product, p.Version = m[1], m[2]
		}
	case strings.HasPrefix(text, "+OK"):
		p.Service = "pop3"
		if m := reMailer.FindStringSubmatch(text); m != nil {
			p.Product, p.Version = m[1], m[2]
		}
	case strings.HasPrefix(text, "* OK"):
		p.Service = "imap"
		if m := reMailer.FindStringSubmatch(text); m != nil {
			p.Product, p.Version = m[1], m[2]
		}
	case len(data) >= 3 && data[0] == 0xff && (data[1] >= 0xfb && data[1] <= 0xfe):
		p.Service = "telnet"
		p.Banner = sanitize(stripTelnet(data), 200)
		if p.Banner == "" {
			p.Banner = "telnet negotiation"
		}
	case len(data) >= 3 && data[0] == 0x15 && data[1] == 0x03:
		// A TLS alert: the port wants a TLS handshake.
		p.Banner = "TLS"
	default:
		if m := reVersion.FindString(p.Banner); m != "" && p.Version == "" && len(p.Banner) < 80 {
			p.Version = m
		}
	}
}

// stripTelnet removes the option negotiation of a telnet greeting.
func stripTelnet(data []byte) string {
	var out []byte
	for i := 0; i < len(data); i++ {
		if data[i] == 0xff && i+2 < len(data) {
			i += 2
			continue
		}
		out = append(out, data[i])
	}
	return string(out)
}

// sanitize keeps the printable text of a banner, on one line.
func sanitize(s string, limit int) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r == ' ':
			space = b.Len() > 0
		case r < 0x20 || r == 0x7f || r == '\uFFFD':
		default:
			if space {
				b.WriteByte(' ')
				space = false
			}
			b.WriteRune(r)
		}
	}
	return truncate(strings.TrimSpace(b.String()), limit)
}

// InspectTLS connects to host:port and reports the certificate chain.
func InspectTLS(ctx context.Context, host string, port int, timeout time.Duration) (*TLSInfo, []string, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: &tls.Config{InsecureSkipVerify: true, ServerName: host}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, nil, simplifyErr(err)
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	info := tlsInfo(state)
	var chain []string
	for _, c := range state.PeerCertificates {
		chain = append(chain, certName(c.Subject.CommonName, c.Subject.Organization))
	}
	return info, chain, nil
}

package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// PingResult is the answer to one echo request.
type PingResult struct {
	OK      bool
	Expired bool // the TTL ran out on the way: From is the router there
	RTT     time.Duration
	TTL     int
	From    string
	Error   string
}

// ARPEntry is a row of the system's neighbor cache.
type ARPEntry struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Vendor    string `json:"vendor"`
	Type      string `json:"type"`
	Interface int    `json:"interface"`
}

// ARPTable returns the system's neighbor cache, with the makers of the
// adapters.
func ARPTable() ([]ARPEntry, error) {
	entries, err := arpTable()
	if err != nil {
		return nil, err
	}
	for i := range entries {
		entries[i].Vendor = VendorOf(entries[i].MAC)
	}
	sort.Slice(entries, func(a, b int) bool {
		x, _ := netip.ParseAddr(entries[a].IP)
		y, _ := netip.ParseAddr(entries[b].IP)
		return x.Less(y)
	})
	return entries, nil
}

// PingReply is one line of a ping.
type PingReply struct {
	Seq   int     `json:"seq"`
	OK    bool    `json:"ok"`
	RTTMs float64 `json:"rttMs"`
	TTL   int     `json:"ttl"`
	From  string  `json:"from"`
	Error string  `json:"error"`
}

// PingStats sums up a ping.
type PingStats struct {
	Host     string  `json:"host"`
	IP       string  `json:"ip"`
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"lossPct"`
	MinMs    float64 `json:"minMs"`
	AvgMs    float64 `json:"avgMs"`
	MaxMs    float64 `json:"maxMs"`
	JitterMs float64 `json:"jitterMs"`
}

// PingStream pings a host count times (0: until ctx is done), reporting
// each reply through emit.
func PingStream(ctx context.Context, host string, count, intervalMs, timeoutMs, size int, emit func(PingReply)) (PingStats, error) {
	ip, err := ResolveIPv4(ctx, host)
	if err != nil {
		return PingStats{}, err
	}
	if count <= 0 || count > 100000 {
		count = 100000
	}
	interval := time.Duration(max(intervalMs, 100)) * time.Millisecond
	timeout := time.Duration(min(max(timeoutMs, 100), 10000)) * time.Millisecond
	stats := PingStats{Host: host, IP: ip.String(), MinMs: math.Inf(1)}
	var sum, sumSq float64
	for seq := 1; seq <= count && ctx.Err() == nil; seq++ {
		start := time.Now()
		r := pingOnce(ip, timeout, 0, size)
		reply := PingReply{Seq: seq, OK: r.OK, RTTMs: ms(r.RTT), TTL: r.TTL, From: r.From, Error: r.Error}
		stats.Sent++
		if r.OK {
			stats.Received++
			sum += reply.RTTMs
			sumSq += reply.RTTMs * reply.RTTMs
			stats.MinMs = math.Min(stats.MinMs, reply.RTTMs)
			stats.MaxMs = math.Max(stats.MaxMs, reply.RTTMs)
		} else if reply.Error == "" {
			reply.Error = "no reply"
		}
		emit(reply)
		if seq == count {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(max(interval-time.Since(start), 0)):
		}
	}
	if stats.Received > 0 {
		n := float64(stats.Received)
		stats.AvgMs = sum / n
		stats.JitterMs = math.Sqrt(math.Max(sumSq/n-stats.AvgMs*stats.AvgMs, 0))
	} else {
		stats.MinMs = 0
	}
	if stats.Sent > 0 {
		stats.LossPct = 100 * float64(stats.Sent-stats.Received) / float64(stats.Sent)
	}
	return stats, nil
}

// Hop is one router on the way to a host.
type Hop struct {
	TTL     int       `json:"ttl"`
	IP      string    `json:"ip"`
	Host    string    `json:"host"`
	RTTs    []float64 `json:"rtts"` // -1 for a probe nobody answered
	Reached bool      `json:"reached"`
}

// Traceroute finds the routers on the way to a host, three probes each,
// reporting every hop through emit.
func Traceroute(ctx context.Context, host string, maxHops, timeoutMs int, emit func(Hop)) error {
	ip, err := ResolveIPv4(ctx, host)
	if err != nil {
		return err
	}
	maxHops = min(max(maxHops, 1), 64)
	timeout := time.Duration(min(max(timeoutMs, 200), 5000)) * time.Millisecond
	silent := 0
	for ttl := 1; ttl <= maxHops && ctx.Err() == nil; ttl++ {
		hop := Hop{TTL: ttl}
		for range 3 {
			if ctx.Err() != nil {
				break
			}
			r := pingOnce(ip, timeout, ttl, 32)
			if r.OK || r.Expired {
				hop.RTTs = append(hop.RTTs, ms(r.RTT))
				hop.IP = r.From
				hop.Reached = hop.Reached || r.OK
			} else {
				hop.RTTs = append(hop.RTTs, -1)
			}
		}
		if hop.IP != "" {
			silent = 0
			if a, err := netip.ParseAddr(hop.IP); err == nil {
				hop.Host = reverseDNS(ctx, a, 1200*time.Millisecond)
			}
		} else {
			silent++
		}
		emit(hop)
		if hop.Reached || silent >= 8 {
			break
		}
	}
	return nil
}

// DNSRecord is a record of a DNS answer.
type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   int    `json:"ttl"`
	Value string `json:"value"`
}

// DNSResult is the answer to a lookup.
type DNSResult struct {
	Query     string      `json:"query"`
	Server    string      `json:"server"`
	Records   []DNSRecord `json:"records"`
	Notes     []string    `json:"notes"`
	ElapsedMs float64     `json:"elapsedMs"`
}

// SystemDNS returns the first DNS server of the machine, or a public one.
func SystemDNS() string {
	ifaces, _ := Interfaces()
	for _, it := range ifaces {
		if !it.Up {
			continue
		}
		for _, d := range it.DNS {
			if a, err := netip.ParseAddr(d); err == nil && a.Is4() && !a.IsLoopback() {
				return d
			}
		}
	}
	return "1.1.1.1"
}

var rcodes = map[int]string{1: "format error", 2: "server failure", 3: "no such domain (NXDOMAIN)", 4: "not implemented", 5: "refused"}

// DNSLookup asks a server for records of the given types. An address is
// looked up in reverse. server is empty for the system's.
func DNSLookup(ctx context.Context, name string, types []string, server string) (DNSResult, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return DNSResult{}, errors.New("enter a name or an address to look up")
	}
	if server = strings.TrimSpace(server); server == "" {
		server = SystemDNS()
	}
	srv, err := netip.ParseAddr(server)
	if err != nil {
		return DNSResult{}, fmt.Errorf("%q is not the address of a DNS server", server)
	}
	res := DNSResult{Query: name, Server: server}
	var qtypes []uint16
	if ip, err := netip.ParseAddr(name); err == nil {
		name = reverseName(ip)
		res.Query = name
		qtypes = []uint16{dnsPTR}
	} else {
		if !validHost(name) {
			return res, fmt.Errorf("%q is not a host name", name)
		}
		for _, t := range types {
			if q, ok := dnsTypeByName(t); ok {
				qtypes = append(qtypes, q)
			}
		}
		if len(qtypes) == 0 {
			qtypes = []uint16{dnsA, dnsAAAA}
		}
	}
	start := time.Now()
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	results := make([][]DNSRecord, len(qtypes))
	for i, qt := range qtypes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msg, err := dnsExchange(ctx, srv, name, qt)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				res.Notes = append(res.Notes, dnsTypeNames[qt]+": "+err.Error())
				return
			}
			if rc := msg.rcode(); rc != 0 {
				note := rcodes[rc]
				if note == "" {
					note = fmt.Sprintf("error %d", rc)
				}
				if !contains(res.Notes, note) {
					res.Notes = append(res.Notes, note)
				}
				return
			}
			for _, rr := range msg.Answers {
				tn := dnsTypeNames[rr.Type]
				if tn == "" {
					tn = fmt.Sprintf("TYPE%d", rr.Type)
				}
				results[i] = append(results[i], DNSRecord{Name: rr.Name, Type: tn, TTL: int(rr.TTL), Value: rr.Value()})
			}
		}()
	}
	wg.Wait()
	seen := map[string]bool{}
	for _, list := range results {
		for _, r := range list {
			if key := r.Name + "|" + r.Type + "|" + r.Value; !seen[key] {
				seen[key] = true
				res.Records = append(res.Records, r)
			}
		}
	}
	sort.Strings(res.Notes)
	res.ElapsedMs = ms(time.Since(start))
	return res, nil
}

// dnsExchange sends one query over UDP, and again over TCP if the answer
// was cut short.
func dnsExchange(ctx context.Context, server netip.Addr, name string, qtype uint16) (dnsMsg, error) {
	id := uint16(time.Now().UnixNano())
	pkt, err := buildDNSQuery(id, true, dnsQuestion{Name: name, Type: qtype, Class: 1})
	if err != nil {
		return dnsMsg{}, err
	}
	addr := netip.AddrPortFrom(server, 53).String()
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return dnsMsg{}, simplifyErr(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		return dnsMsg{}, simplifyErr(err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return dnsMsg{}, errors.New("the server did not answer")
	}
	msg, err := parseDNS(buf[:n])
	if err != nil && len(msg.Answers) == 0 {
		return msg, err
	}
	if !msg.truncated() {
		return msg, nil
	}
	tc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return msg, nil
	}
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := tc.Write(append([]byte{byte(len(pkt) >> 8), byte(len(pkt))}, pkt...)); err != nil {
		return msg, nil
	}
	var l [2]byte
	if _, err := io.ReadFull(tc, l[:]); err != nil {
		return msg, nil
	}
	full := make([]byte, int(l[0])<<8|int(l[1]))
	if _, err := io.ReadFull(tc, full); err != nil {
		return msg, nil
	}
	if m, err := parseDNS(full); err == nil {
		return m, nil
	}
	return msg, nil
}

// WhoisSection is the answer of one WHOIS server.
type WhoisSection struct {
	Server string `json:"server"`
	Text   string `json:"text"`
}

// Whois looks a domain, an address or an AS number up, starting at IANA
// and following the servers it is referred to.
func Whois(ctx context.Context, query string) ([]WhoisSection, error) {
	query = strings.TrimSpace(query)
	if !validHost(query) {
		return nil, errors.New("enter a domain, an address or an AS number")
	}
	server := "whois.iana.org"
	asked := map[string]bool{}
	var out []WhoisSection
	for range 4 {
		if asked[server] || !validHost(server) {
			break
		}
		asked[server] = true
		text, err := whoisQuery(ctx, server, query)
		if err != nil {
			if len(out) == 0 {
				return nil, fmt.Errorf("%s: %w", server, err)
			}
			break
		}
		out = append(out, WhoisSection{Server: server, Text: text})
		next := ""
		for _, line := range strings.Split(text, "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "refer", "whois", "registrar whois server", "referralserver":
				v = strings.TrimSpace(v)
				v = strings.TrimPrefix(strings.TrimPrefix(v, "whois://"), "rwhois://")
				if h, _, err := net.SplitHostPort(v); err == nil {
					v = h
				}
				if v != "" && !asked[strings.ToLower(v)] {
					next = strings.ToLower(v)
				}
			}
		}
		if next == "" {
			break
		}
		server = next
	}
	return out, nil
}

func whoisQuery(ctx context.Context, server, query string) (string, error) {
	d := net.Dialer{Timeout: 6 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, "43"))
	if err != nil {
		return "", simplifyErr(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "%s\r\n", query); err != nil {
		return "", simplifyErr(err)
	}
	data, _ := io.ReadAll(io.LimitReader(conn, 256<<10))
	if len(data) == 0 {
		return "", errors.New("no answer")
	}
	return strings.ToValidUTF8(strings.ReplaceAll(string(data), "\r\n", "\n"), "?"), nil
}

// WakeOnLAN broadcasts the magic packet that wakes the machine with the
// given MAC address, from every network of this one. It returns how many
// packets were sent.
func WakeOnLAN(mac string) (int, error) {
	h := macHex(mac)
	if h == "" {
		return 0, errors.New("enter a MAC address, as aa:bb:cc:dd:ee:ff")
	}
	var hw [6]byte
	fmt.Sscanf(h, "%02X%02X%02X%02X%02X%02X", &hw[0], &hw[1], &hw[2], &hw[3], &hw[4], &hw[5])
	pkt := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	for range 16 {
		pkt = append(pkt, hw[:]...)
	}
	sent := 0
	ifaces, _ := Interfaces()
	for _, it := range ifaces {
		a, ok := it.addr()
		p, ok2 := it.prefix()
		if !ok || !ok2 || !it.Up || it.Type == "loopback" {
			continue
		}
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: a.AsSlice()})
		if err != nil {
			continue
		}
		directed := numIP(ipNum(p.Masked().Addr()) | ^(^uint32(0) << (32 - p.Bits())))
		for _, dst := range []netip.Addr{directed, netip.AddrFrom4([4]byte{255, 255, 255, 255})} {
			for _, port := range []uint16{9, 7} {
				if _, err := conn.WriteToUDPAddrPort(pkt, netip.AddrPortFrom(dst, port)); err == nil {
					sent++
				}
			}
		}
		conn.Close()
	}
	if sent == 0 {
		return 0, errors.New("no network to send the wake-up packet from")
	}
	return sent, nil
}

// Header is a header of an HTTP response.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Redirect is a step on the way to the final response.
type Redirect struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
}

// HTTPReport is what InspectHTTP learned about a URL.
type HTTPReport struct {
	URL        string     `json:"url"`
	FinalURL   string     `json:"finalUrl"`
	Proto      string     `json:"proto"`
	Status     int        `json:"status"`
	StatusText string     `json:"statusText"`
	RemoteAddr string     `json:"remoteAddr"`
	Headers    []Header   `json:"headers"`
	Redirects  []Redirect `json:"redirects"`
	TLS        *TLSInfo   `json:"tls"`
	Chain      []string   `json:"chain"`
	Trusted    bool       `json:"trusted"`
	TLSError   string     `json:"tlsError"`
	Title      string     `json:"title"`
	Bytes      int        `json:"bytes"`
	DNSMs      float64    `json:"dnsMs"`
	ConnectMs  float64    `json:"connectMs"`
	TLSMs      float64    `json:"tlsMs"`
	TTFBMs     float64    `json:"ttfbMs"`
	TotalMs    float64    `json:"totalMs"`
}

// InspectHTTP requests a URL and reports the response, the redirects on
// the way, the certificate and how long each step took. Certificates that
// do not verify are reported, not refused.
func InspectHTTP(ctx context.Context, raw string) (HTTPReport, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return HTTPReport{}, errors.New("enter a URL")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return HTTPReport{}, errors.New("enter an http or https URL")
	}
	rep := HTTPReport{URL: u.String()}
	var (
		mu                                   sync.Mutex
		dnsStart, connStart, tlsStart, start time.Time
	)
	trace := &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { mu.Lock(); dnsStart = time.Now(); mu.Unlock() },
		DNSDone:           func(httptrace.DNSDoneInfo) { mu.Lock(); rep.DNSMs = ms(time.Since(dnsStart)); mu.Unlock() },
		ConnectStart:      func(string, string) { mu.Lock(); connStart = time.Now(); mu.Unlock() },
		ConnectDone:       func(string, string, error) { mu.Lock(); rep.ConnectMs = ms(time.Since(connStart)); mu.Unlock() },
		TLSHandshakeStart: func() { mu.Lock(); tlsStart = time.Now(); mu.Unlock() },
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			mu.Lock()
			rep.TLSMs = ms(time.Since(tlsStart))
			mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			rep.RemoteAddr = info.Conn.RemoteAddr().String()
			mu.Unlock()
		},
		GotFirstResponseByte: func() { mu.Lock(); rep.TTFBMs = ms(time.Since(start)); mu.Unlock() },
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
			Proxy:             http.ProxyFromEnvironment,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if resp := req.Response; resp != nil {
				mu.Lock()
				rep.Redirects = append(rep.Redirects, Redirect{URL: via[len(via)-1].URL.String(), Status: resp.StatusCode})
				mu.Unlock()
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, u.String(), nil)
	if err != nil {
		return rep, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; NetScope)")
	start = time.Now()
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return rep, simplifyErr(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	mu.Lock()
	defer mu.Unlock()
	rep.TotalMs = ms(time.Since(start))
	rep.FinalURL = resp.Request.URL.String()
	rep.Proto, rep.Status = resp.Proto, resp.StatusCode
	rep.StatusText = strings.TrimSpace(strings.TrimPrefix(resp.Status, fmt.Sprint(resp.StatusCode)))
	rep.Bytes = len(body)
	for k, vs := range resp.Header {
		for _, v := range vs {
			rep.Headers = append(rep.Headers, Header{Name: k, Value: truncate(v, 600)})
		}
	}
	sort.Slice(rep.Headers, func(a, b int) bool { return rep.Headers[a].Name < rep.Headers[b].Name })
	if m := reTitle.FindSubmatch(body); m != nil {
		rep.Title = truncate(strings.Join(strings.Fields(htmlUnescape(string(m[1]))), " "), 160)
	}
	if cs := resp.TLS; cs != nil {
		rep.TLS = tlsInfo(*cs)
		for _, c := range cs.PeerCertificates {
			rep.Chain = append(rep.Chain, certName(c.Subject.CommonName, c.Subject.Organization))
		}
		if len(cs.PeerCertificates) > 0 {
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, verr := cs.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: resp.Request.URL.Hostname(), Intermediates: inter})
			rep.Trusted = verr == nil
			if verr != nil {
				rep.TLSError = verr.Error()
			}
		}
	}
	return rep, nil
}

// PublicIP asks a public service which address this network reaches the
// internet from.
func PublicIP(ctx context.Context) (string, error) {
	client := &http.Client{Timeout: 6 * time.Second}
	var last error
	for _, u := range []string{"https://api.ipify.org", "https://icanhazip.com", "https://checkip.amazonaws.com"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := client.Do(req)
		if err != nil {
			last = err
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if ip, err := netip.ParseAddr(strings.TrimSpace(string(data))); err == nil {
			return ip.String(), nil
		}
	}
	if last != nil {
		return "", errors.New("cannot reach the internet")
	}
	return "", errors.New("no answer")
}

// Discovered is a device that advertises itself on the network.
type Discovered struct {
	IP       string        `json:"ip"`
	Hostname string        `json:"hostname"`
	Services []MDNSService `json:"services"`
	UPnP     *UPnPInfo     `json:"upnp"`
}

// Discover browses mDNS and SSDP on every network of this machine.
func Discover(ctx context.Context) []Discovered {
	ln := newLocalNet()
	var (
		wg sync.WaitGroup
		m  map[netip.Addr]*mdnsHost
		u  map[netip.Addr]*UPnPInfo
	)
	wg.Add(2)
	go func() { defer wg.Done(); m = mdnsBrowse(ctx, ln.ifaces, 5*time.Second) }()
	go func() { defer wg.Done(); u = ssdpDiscover(ctx, ln.ifaces, 4*time.Second) }()
	wg.Wait()
	byIP := map[netip.Addr]*Discovered{}
	get := func(ip netip.Addr) *Discovered {
		if byIP[ip] == nil {
			byIP[ip] = &Discovered{IP: ip.String(), Services: []MDNSService{}}
		}
		return byIP[ip]
	}
	for ip, h := range m {
		if len(h.Services) == 0 && h.Hostname == "" {
			continue
		}
		d := get(ip)
		d.Hostname, d.Services = h.Hostname, h.Services
		sort.Slice(d.Services, func(a, b int) bool { return d.Services[a].Type < d.Services[b].Type })
	}
	for ip, info := range u {
		d := get(ip)
		d.UPnP = info
		if d.Hostname == "" {
			d.Hostname = info.FriendlyName
		}
	}
	out := make([]Discovered, 0, len(byIP))
	for _, d := range byIP {
		out = append(out, *d)
	}
	sort.Slice(out, func(a, b int) bool {
		x, _ := netip.ParseAddr(out[a].IP)
		y, _ := netip.ParseAddr(out[b].IP)
		return x.Less(y)
	})
	return out
}

// PortScanOptions says what a port scan of one host covers.
type PortScanOptions struct {
	Host        string `json:"host"`
	Preset      string `json:"preset"`
	Custom      string `json:"custom"`
	TimeoutMs   int    `json:"timeoutMs"`
	Concurrency int    `json:"concurrency"`
	Banners     bool   `json:"banners"`
}

// PortScanEvent is a step of a port scan.
type PortScanEvent struct {
	Type  string `json:"type"` // port, progress
	Port  *Port  `json:"port"`
	Done  int    `json:"done"`
	Total int    `json:"total"`
}

// PortScanResult sums up a port scan.
type PortScanResult struct {
	Host       string   `json:"host"`
	IP         string   `json:"ip"`
	Scanned    int      `json:"scanned"`
	Open       int      `json:"open"`
	Closed     int      `json:"closed"`
	Filtered   int      `json:"filtered"`
	DurationMs int64    `json:"durationMs"`
	Canceled   bool     `json:"canceled"`
	Ports      []Port   `json:"ports"`
	SMB        *SMBInfo `json:"smb"`
	OS         OSGuess  `json:"os"`
}

// PortScan scans the ports of one host, reporting open ports as they are
// found and again once their service is known.
func PortScan(ctx context.Context, opts PortScanOptions, emit func(PortScanEvent)) (PortScanResult, error) {
	res := PortScanResult{Host: strings.TrimSpace(opts.Host)}
	ip, err := ResolveIPv4(ctx, res.Host)
	if err != nil {
		return res, err
	}
	res.IP = ip.String()
	ports, err := ResolvePorts(opts.Preset, opts.Custom)
	if err != nil {
		return res, err
	}
	if len(ports) == 0 {
		return res, errors.New("choose the ports to scan")
	}
	timeout := time.Duration(min(max(opts.TimeoutMs, 100), 10000)) * time.Millisecond
	workers := min(max(opts.Concurrency, 1), 1000)
	start := time.Now()
	var (
		mu      sync.Mutex
		done    int
		last    time.Time
		found   = map[int]*Port{}
		probeWG sync.WaitGroup
		limit   = make(chan struct{}, 8)
	)
	counts := scanPorts(ctx, ip, ports, timeout, workers, func(p Port) {
		mu.Lock()
		cp := p
		found[p.Port] = &cp
		mu.Unlock()
		emit(PortScanEvent{Type: "port", Port: &p})
		if !opts.Banners {
			return
		}
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			limit <- struct{}{}
			defer func() { <-limit }()
			probed := p
			probeService(ctx, ip, &probed, timeout)
			mu.Lock()
			found[p.Port] = &probed
			mu.Unlock()
			emit(PortScanEvent{Type: "port", Port: &probed})
		}()
	}, func() {
		mu.Lock()
		done++
		d, send := done, time.Since(last) > 120*time.Millisecond || done == len(ports)
		if send {
			last = time.Now()
		}
		mu.Unlock()
		if send {
			emit(PortScanEvent{Type: "progress", Done: d, Total: len(ports)})
		}
	})
	probeWG.Wait()
	host := Host{IP: res.IP, LatencyMs: -1}
	for _, p := range found {
		res.Ports = append(res.Ports, *p)
	}
	sortPorts(res.Ports)
	if found[445] != nil && ctx.Err() == nil {
		res.SMB = smbProbe(ctx, ip, max(timeout, 1500*time.Millisecond))
	}
	host.Ports, host.SMB = res.Ports, res.SMB
	if r := pingOnce(ip, timeout, 0, 32); r.OK {
		host.TTL = r.TTL
	}
	classify(&host)
	res.OS = host.OS
	res.Scanned = counts.Open + counts.Closed + counts.Filtered
	res.Open, res.Closed, res.Filtered = counts.Open, counts.Closed, counts.Filtered
	res.DurationMs = time.Since(start).Milliseconds()
	res.Canceled = ctx.Err() != nil
	return res, nil
}

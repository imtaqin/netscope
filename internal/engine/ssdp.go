package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

var ssdpGroup = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}

const ssdpSearch = "M-SEARCH * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"MAN: \"ssdp:discover\"\r\n" +
	"MX: 2\r\n" +
	"ST: ssdp:all\r\n" +
	"USER-AGENT: NetScope/1.0 UPnP/1.1\r\n\r\n"

type ssdpFound struct {
	info      *UPnPInfo
	locations []string
	root      string
}

// ssdpDiscover asks the local networks for UPnP devices and reads the
// description each one points to. It returns them by address.
func ssdpDiscover(ctx context.Context, ifaces []Interface, wait time.Duration) map[netip.Addr]*UPnPInfo {
	var mu sync.Mutex
	found := map[netip.Addr]*ssdpFound{}
	var conns []*net.UDPConn
	var wg sync.WaitGroup
	for _, it := range ifaces {
		a, ok := it.addr()
		if !ok {
			continue
		}
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: a.AsSlice()})
		if err != nil {
			continue
		}
		if in, err := net.InterfaceByIndex(it.Index); err == nil {
			pc := ipv4.NewPacketConn(conn)
			pc.SetMulticastInterface(in)
			pc.SetMulticastTTL(2)
		}
		conns = append(conns, conn)
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 4096)
			for {
				n, from, err := conn.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				hdr := parseSSDP(buf[:n])
				if hdr == nil {
					continue
				}
				src := from.Addr().Unmap()
				mu.Lock()
				f := found[src]
				if f == nil {
					f = &ssdpFound{info: &UPnPInfo{}}
					found[src] = f
				}
				if s := hdr.Get("Server"); s != "" && f.info.Server == "" {
					f.info.Server = s
				}
				st := hdr.Get("St")
				if st != "" && !contains(f.info.Targets, st) && len(f.info.Targets) < 24 && !strings.HasPrefix(st, "uuid:") {
					f.info.Targets = append(f.info.Targets, st)
				}
				if loc := hdr.Get("Location"); loc != "" && sameHost(loc, src) {
					if !contains(f.locations, loc) && len(f.locations) < 6 {
						f.locations = append(f.locations, loc)
					}
					if st == "upnp:rootdevice" && f.root == "" {
						f.root = loc
					}
				}
				mu.Unlock()
			}
		}()
	}
	out := map[netip.Addr]*UPnPInfo{}
	if len(conns) == 0 {
		return out
	}
	send := func() {
		for _, c := range conns {
			c.WriteToUDP([]byte(ssdpSearch), ssdpGroup)
		}
	}
	send()
	select {
	case <-ctx.Done():
	case <-time.After(700 * time.Millisecond):
		send()
		select {
		case <-ctx.Done():
		case <-time.After(wait - 700*time.Millisecond):
		}
	}
	for _, c := range conns {
		c.Close()
	}
	wg.Wait()

	// Read the device descriptions, a few at a time.
	sem := make(chan struct{}, 8)
	for ip, f := range found {
		out[ip] = f.info
		loc := f.root
		if loc == "" && len(f.locations) > 0 {
			loc = f.locations[0]
		}
		if loc == "" || ctx.Err() != nil {
			continue
		}
		f.info.Location = loc
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			fetchUPnPDescription(ctx, loc, f.info)
		}()
	}
	wg.Wait()
	return out
}

func parseSSDP(b []byte) textproto.MIMEHeader {
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(b)))
	line, err := r.ReadLine()
	if err != nil || !(strings.HasPrefix(line, "HTTP/1.") || strings.HasPrefix(line, "NOTIFY")) {
		return nil
	}
	hdr, _ := r.ReadMIMEHeader()
	return hdr
}

// sameHost reports whether a URL points at the address that sent it, so
// that a device cannot make the scan fetch something elsewhere.
func sameHost(raw string, ip netip.Addr) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && a.Unmap() == ip
}

type upnpDevice struct {
	DeviceType       string `xml:"deviceType"`
	FriendlyName     string `xml:"friendlyName"`
	Manufacturer     string `xml:"manufacturer"`
	ModelDescription string `xml:"modelDescription"`
	ModelName        string `xml:"modelName"`
	ModelNumber      string `xml:"modelNumber"`
	PresentationURL  string `xml:"presentationURL"`
}

var upnpClient = &http.Client{
	Timeout: 3 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func fetchUPnPDescription(ctx context.Context, loc string, info *UPnPInfo) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
	if err != nil {
		return
	}
	resp, err := upnpClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil && len(body) == 0 {
		return
	}
	var root struct {
		Device upnpDevice `xml:"device"`
	}
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	if dec.Decode(&root) != nil {
		return
	}
	d := root.Device
	clean := func(s string) string { return truncate(strings.Join(strings.Fields(s), " "), 120) }
	info.FriendlyName = clean(d.FriendlyName)
	info.Manufacturer = clean(d.Manufacturer)
	info.ModelName = clean(d.ModelName)
	info.ModelNumber = clean(d.ModelNumber)
	info.Description = clean(d.ModelDescription)
	info.DeviceType = clean(d.DeviceType)
	if p := strings.TrimSpace(d.PresentationURL); p != "" {
		if base, err := url.Parse(loc); err == nil {
			if u, err := base.Parse(p); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
				info.PresentationURL = u.String()
			}
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 { // do not cut a UTF-8 sequence
		n--
	}
	return s[:n] + "…"
}

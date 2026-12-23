package engine

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

// The service types asked for besides those devices list themselves.
var mdnsWellKnown = []string{
	"_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_device-info._tcp", "_googlecast._tcp",
	"_androidtvremote2._tcp", "_amzn-wplay._tcp", "_spotify-connect._tcp", "_sonos._tcp", "_hap._tcp",
	"_homekit._tcp", "_matter._tcp", "_matterc._udp", "_hue._tcp", "_esphomelib._tcp", "_miio._udp",
	"_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_scanner._tcp", "_uscan._tcp",
	"_smb._tcp", "_afpovertcp._tcp", "_nfs._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_rfb._tcp", "_http._tcp",
	"_https._tcp", "_workstation._tcp", "_sleep-proxy._udp", "_daap._tcp", "_mediaremotetv._tcp",
	"_rdlink._tcp", "_adisk._tcp", "_touch-able._tcp", "_apple-mobdev2._tcp", "_home-assistant._tcp",
	"_octoprint._tcp", "_mqtt._tcp", "_elg._tcp", "_nvstream._tcp", "_xbmc-jsonrpc._tcp", "_plexmediasvr._tcp",
}

var mdnsGroup = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

type mdnsHost struct {
	Hostname string
	Services []MDNSService
}

type mdnsBrowser struct {
	mu    sync.Mutex
	hosts map[netip.Addr]*mdnsHost
	asked map[string]bool
	conns []*net.UDPConn
}

// mdnsBrowse asks the local networks which services their devices
// advertise, and returns them by the address that answered. It listens for
// wait, or until ctx is done.
func mdnsBrowse(ctx context.Context, ifaces []Interface, wait time.Duration) map[netip.Addr]*mdnsHost {
	b := &mdnsBrowser{hosts: map[netip.Addr]*mdnsHost{}, asked: map[string]bool{}}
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
			pc.SetMulticastTTL(255)
		}
		b.conns = append(b.conns, conn)
		wg.Add(1)
		go func() {
			defer wg.Done()
			b.read(conn)
		}()
	}
	if len(b.conns) == 0 {
		return b.hosts
	}
	types := append([]string{"_services._dns-sd._udp"}, mdnsWellKnown...)
	b.ask(types)
	deadline := time.NewTimer(wait)
	again := time.NewTimer(900 * time.Millisecond)
	defer deadline.Stop()
	defer again.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-deadline.C:
			break loop
		case <-again.C:
			b.mu.Lock()
			all := make([]string, 0, len(b.asked))
			for t := range b.asked {
				all = append(all, t)
			}
			b.mu.Unlock()
			sort.Strings(all)
			b.send(all)
		}
	}
	for _, c := range b.conns {
		c.Close()
	}
	wg.Wait()
	return b.hosts
}

// ask sends queries for the types not asked for yet.
func (b *mdnsBrowser) ask(types []string) {
	b.mu.Lock()
	var fresh []string
	for _, t := range types {
		t = strings.TrimSuffix(strings.TrimSuffix(t, "."), ".local")
		if !b.asked[t] {
			b.asked[t] = true
			fresh = append(fresh, t)
		}
	}
	b.mu.Unlock()
	b.send(fresh)
}

func (b *mdnsBrowser) send(types []string) {
	for len(types) > 0 {
		n := min(len(types), 8)
		qs := make([]dnsQuestion, 0, n)
		for _, t := range types[:n] {
			// The top bit of the class asks for a unicast answer.
			qs = append(qs, dnsQuestion{Name: t + ".local", Type: dnsPTR, Class: 1 | 0x8000})
		}
		types = types[n:]
		pkt, err := buildDNSQuery(0, false, qs...)
		if err != nil {
			continue
		}
		for _, c := range b.conns {
			c.WriteToUDP(pkt, mdnsGroup)
		}
	}
}

func (b *mdnsBrowser) read(conn *net.UDPConn) {
	buf := make([]byte, 9000)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		msg, _ := parseDNS(buf[:n])
		if !msg.response() {
			continue
		}
		src := from.Addr().Unmap()
		var more []string
		b.mu.Lock()
		h := b.hosts[src]
		if h == nil {
			h = &mdnsHost{}
			b.hosts[src] = h
		}
		more = h.merge(msg, src)
		b.mu.Unlock()
		if len(more) > 0 {
			b.ask(more)
		}
	}
}

// merge adds the records of a response to the host and returns the service
// types it lists.
func (h *mdnsHost) merge(msg dnsMsg, src netip.Addr) (types []string) {
	records := append(append([]dnsRR{}, msg.Answers...), msg.Extra...)
	find := func(typ, instance string) *MDNSService {
		for i := range h.Services {
			if h.Services[i].Type == typ && h.Services[i].Instance == instance {
				return &h.Services[i]
			}
		}
		h.Services = append(h.Services, MDNSService{Type: typ, Instance: instance, TXT: map[string]string{}})
		return &h.Services[len(h.Services)-1]
	}
	// split separates "Living Room._airplay._tcp.local" into its parts.
	split := func(full string) (instance, typ string, ok bool) {
		full = strings.TrimSuffix(full, ".local")
		for _, proto := range []string{"._tcp", "._udp"} {
			if strings.HasSuffix(full, proto) {
				rest := strings.TrimSuffix(full, proto)
				i := strings.LastIndex(rest, "._")
				if i < 0 {
					if strings.HasPrefix(rest, "_") {
						return "", rest + proto, true
					}
					return "", "", false
				}
				return rest[:i], rest[i+1:] + proto, true
			}
		}
		return "", "", false
	}
	for _, rr := range records {
		switch rr.Type {
		case dnsPTR:
			if strings.HasPrefix(rr.Name, "_services._dns-sd._udp") {
				types = append(types, rr.Target)
				continue
			}
			if strings.HasSuffix(rr.Name, ".arpa") {
				if h.Hostname == "" {
					h.Hostname = strings.TrimSuffix(rr.Target, ".local")
				}
				continue
			}
			if instance, typ, ok := split(rr.Target); ok && instance != "" {
				find(typ, instance)
			}
		case dnsSRV:
			if instance, typ, ok := split(rr.Name); ok && instance != "" {
				s := find(typ, instance)
				s.Host, s.Port = strings.TrimSuffix(rr.Target, ".local"), int(rr.Port)
			}
		case dnsTXT:
			if instance, typ, ok := split(rr.Name); ok && instance != "" {
				s := find(typ, instance)
				for _, kv := range rr.Text {
					if k, v, ok := strings.Cut(kv, "="); ok && k != "" && len(v) <= 200 {
						s.TXT[k] = v
					}
				}
			}
		case dnsA:
			if rr.IP == src {
				h.Hostname = strings.TrimSuffix(rr.Name, ".local")
			}
		}
	}
	if h.Hostname == "" {
		for _, s := range h.Services {
			if s.Host != "" {
				h.Hostname = s.Host
				break
			}
		}
	}
	return types
}

// mdnsReverse asks a host itself, on the mDNS port, for the name of its
// address, which Apple devices, Linux with Avahi and recent Windows answer.
func mdnsReverse(ctx context.Context, ip netip.Addr, timeout time.Duration) string {
	pkt, err := buildDNSQuery(0, false, dnsQuestion{Name: reverseName(ip), Type: dnsPTR, Class: 1})
	if err != nil {
		return ""
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return ""
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.WriteToUDPAddrPort(pkt, netip.AddrPortFrom(ip, 5353)); err != nil {
		return ""
	}
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return ""
		}
		if from.Addr().Unmap() != ip {
			continue
		}
		msg, _ := parseDNS(buf[:n])
		for _, rr := range msg.Answers {
			if rr.Type == dnsPTR && rr.Target != "" {
				return strings.TrimSuffix(rr.Target, ".local")
			}
		}
		return ""
	}
}

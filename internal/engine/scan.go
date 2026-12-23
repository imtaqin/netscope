package engine

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Ports probed for OS evidence when a scan asks for OS detection but no
// port scan.
var osHintPorts = []int{22, 135, 445, 548, 3389, 5555, 8291, 9100, 62078}

// Ports tried to find hosts that answer neither ARP nor ping.
var aliveProbePorts = []int{80, 443, 22, 445, 135, 139, 3389, 53, 8080, 62078}

type scanState struct {
	opts  ScanOptions
	ln    *localNet
	ports []int
	emit  func(ScanEvent)

	mu    sync.Mutex
	hosts map[netip.Addr]*Host
	mdns  map[netip.Addr]*mdnsHost
	upnp  map[netip.Addr]*UPnPInfo

	total    int
	scanned  atomic.Int64
	alive    atomic.Int64
	profiled atomic.Int64
}

// Scan finds the hosts of the targets and profiles each one, reporting
// what it learns through emit as it goes. Canceling ctx ends it early with
// what was found until then. emit may be called from several goroutines.
func Scan(ctx context.Context, opts ScanOptions, emit func(ScanEvent)) (ScanSummary, []Host, error) {
	opts.normalize()
	start := time.Now()
	summary := ScanSummary{
		ID:        start.UTC().Format("20060102-150405.000"),
		Targets:   opts.Targets,
		StartedAt: start.UTC().Format(time.RFC3339),
		Preset:    opts.PortPreset,
	}
	targets, err := ParseTargets(ctx, opts.Targets, true)
	if err != nil {
		return summary, nil, err
	}
	ports, err := ResolvePorts(opts.PortPreset, opts.CustomPorts)
	if err != nil {
		return summary, nil, err
	}
	if len(ports) == 0 && opts.OSDetect {
		ports = osHintPorts
	}
	st := &scanState{
		opts: opts, ln: newLocalNet(), ports: ports, emit: emit, total: len(targets),
		hosts: map[netip.Addr]*Host{}, mdns: map[netip.Addr]*mdnsHost{}, upnp: map[netip.Addr]*UPnPInfo{},
	}
	targetSet := make(map[netip.Addr]bool, len(targets))
	for _, t := range targets {
		targetSet[t] = true
	}
	st.log(fmt.Sprintf("Scanning %d addresses (%s – %s)", len(targets), targets[0], targets[len(targets)-1]))
	emit(ScanEvent{Type: "phase", Phase: "discovery", Total: st.total})

	// Progress, a few times a second.
	tick := make(chan struct{})
	var tickWG sync.WaitGroup
	tickWG.Add(1)
	go func() {
		defer tickWG.Done()
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-tick:
				return
			case <-t.C:
				st.progress()
			}
		}
	}()

	// Browse mDNS and SSDP while the hosts are probed.
	var discWG sync.WaitGroup
	if opts.Discovery {
		ifaces := st.ln.multicastIfaces(targets)
		discWG.Add(2)
		go func() {
			defer discWG.Done()
			found := mdnsBrowse(ctx, ifaces, 4*time.Second)
			st.mu.Lock()
			st.mdns = found
			st.mu.Unlock()
			st.log(fmt.Sprintf("mDNS: %d devices advertise services", len(found)))
			st.refresh()
		}()
		go func() {
			defer discWG.Done()
			found := ssdpDiscover(ctx, ifaces, 3500*time.Millisecond)
			st.mu.Lock()
			st.upnp = found
			st.mu.Unlock()
			st.log(fmt.Sprintf("UPnP: %d devices answered", len(found)))
			st.refresh()
		}()
	}

	// Hosts that are up go to the profilers as they are found.
	profile := make(chan netip.Addr, len(targets)+1)
	var profWG sync.WaitGroup
	for range min(32, len(targets)) {
		profWG.Add(1)
		go func() {
			defer profWG.Done()
			for ip := range profile {
				if ctx.Err() == nil {
					st.profile(ctx, ip)
				}
				st.profiled.Add(1)
			}
		}()
	}

	jobs := make(chan netip.Addr)
	var wg sync.WaitGroup
	for range min(opts.Concurrency, len(targets)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if st.discover(ctx, ip) {
					profile <- ip
				}
				st.scanned.Add(1)
			}
		}()
	}
feed:
	for _, ip := range targets {
		select {
		case jobs <- ip:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	emit(ScanEvent{Type: "phase", Phase: "profiling", Total: st.total})

	// Devices that advertise themselves but answered no probe.
	discWG.Wait()
	if ctx.Err() == nil {
		st.mu.Lock()
		var extra []netip.Addr
		adopt := func(ip netip.Addr, method string) {
			if !targetSet[ip] || st.hosts[ip] != nil {
				return
			}
			st.hosts[ip] = &Host{IP: ip.String(), IPNum: ipNum(ip), LatencyMs: -1, Methods: []string{method}}
			st.alive.Add(1)
			extra = append(extra, ip)
		}
		for ip := range st.mdns {
			adopt(ip, "mdns")
		}
		for ip := range st.upnp {
			adopt(ip, "ssdp")
		}
		st.mu.Unlock()
		for _, ip := range extra {
			profile <- ip
		}
	}
	close(profile)
	profWG.Wait()
	close(tick)
	tickWG.Wait()

	// The final word on every host. The system's neighbor cache fills in
	// the MAC addresses of hosts whose ARP reply was missed.
	cache := map[string]string{}
	if entries, err := arpTable(); err == nil {
		for _, e := range entries {
			cache[e.IP] = e.MAC
		}
	}
	st.mu.Lock()
	hosts := make([]Host, 0, len(st.hosts))
	for ip, h := range st.hosts {
		if _, onLink := st.ln.onLink(ip); h.MAC == "" && onLink && cache[h.IP] != "" {
			h.MAC = cache[h.IP]
			h.Vendor, h.RandomMAC = VendorOf(h.MAC), IsRandomMAC(h.MAC)
		}
		st.applyDiscovery(ip, h)
		classify(h)
		h.Done = true
		h.PortsDone = true
		hosts = append(hosts, cloneHost(h))
	}
	st.mu.Unlock()
	sort.Slice(hosts, func(a, b int) bool { return hosts[a].IPNum < hosts[b].IPNum })
	for i := range hosts {
		summary.OpenPorts += len(hosts[i].Ports)
	}
	summary.Scanned = int(st.scanned.Load())
	summary.Alive = len(hosts)
	summary.Canceled = ctx.Err() != nil
	summary.DurationMs = time.Since(start).Milliseconds()
	st.progress()
	return summary, hosts, nil
}

func (st *scanState) log(msg string) { st.emit(ScanEvent{Type: "log", Message: msg}) }

func (st *scanState) progress() {
	st.emit(ScanEvent{Type: "progress", Scanned: int(st.scanned.Load()), Total: st.total,
		Alive: int(st.alive.Load()), Profiled: int(st.profiled.Load())})
}

// refresh applies what browsing found to the hosts known so far.
func (st *scanState) refresh() {
	st.mu.Lock()
	var changed []Host
	for ip, h := range st.hosts {
		if st.applyDiscovery(ip, h) {
			classify(h)
			changed = append(changed, cloneHost(h))
		}
	}
	st.mu.Unlock()
	for i := range changed {
		st.emit(ScanEvent{Type: "host", Host: &changed[i]})
	}
}

// applyDiscovery copies a host's mDNS and UPnP findings onto it. The
// caller holds st.mu.
func (st *scanState) applyDiscovery(ip netip.Addr, h *Host) bool {
	changed := false
	if m := st.mdns[ip]; m != nil && len(h.Services) != len(m.Services) {
		h.Services = append([]MDNSService(nil), m.Services...)
		sort.Slice(h.Services, func(a, b int) bool { return h.Services[a].Type < h.Services[b].Type })
		changed = true
	}
	if m := st.mdns[ip]; m != nil && m.Hostname != "" && !hasName(h, m.Hostname, "mdns") {
		h.Names = append(h.Names, NameEntry{Name: m.Hostname, Source: "mdns"})
		changed = true
	}
	if u := st.upnp[ip]; u != nil && h.UPnP == nil {
		h.UPnP = u
		if u.FriendlyName != "" {
			h.Names = append(h.Names, NameEntry{Name: u.FriendlyName, Source: "upnp"})
		}
		changed = true
	}
	return changed
}

func hasName(h *Host, name, source string) bool {
	for _, n := range h.Names {
		if n.Name == name && n.Source == source {
			return true
		}
	}
	return false
}

// update changes a host under the lock, classifies it and reports it.
func (st *scanState) update(ip netip.Addr, fn func(h *Host)) {
	st.mu.Lock()
	h := st.hosts[ip]
	if h == nil {
		st.mu.Unlock()
		return
	}
	fn(h)
	st.applyDiscovery(ip, h)
	classify(h)
	c := cloneHost(h)
	st.mu.Unlock()
	st.emit(ScanEvent{Type: "host", Host: &c})
}

// discover finds out whether a host is up, and records it if so.
func (st *scanState) discover(ctx context.Context, ip netip.Addr) bool {
	h := &Host{IP: ip.String(), IPNum: ipNum(ip), LatencyMs: -1}
	it, onLink := st.ln.onLink(ip)
	alive := false
	if self, ok := st.ln.self[ip]; ok {
		alive = true
		h.IsSelf, h.MAC, h.LatencyMs = true, self.MAC, 0
		h.Methods = []string{"self"}
		if name, err := os.Hostname(); err == nil {
			h.Names = append(h.Names, NameEntry{Name: name, Source: "self"})
		}
	} else {
		var (
			wg   sync.WaitGroup
			mac  string
			ping PingResult
		)
		if st.opts.ARP && onLink {
			wg.Add(1)
			go func() {
				defer wg.Done()
				src, _ := it.addr()
				mac, _ = arpResolve(ip, src)
			}()
		}
		if st.opts.Ping {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ping = pingOnce(ip, st.opts.timeout(), 0, 32)
				if !ping.OK && !onLink && ctx.Err() == nil {
					ping = pingOnce(ip, st.opts.timeout(), 0, 32) // routed paths lose more
				}
			}()
		}
		wg.Wait()
		if mac != "" {
			alive = true
			h.MAC = mac
			h.Methods = append(h.Methods, "arp")
		}
		if ping.OK {
			alive = true
			h.LatencyMs, h.TTL = ms(ping.RTT), ping.TTL
			h.Methods = append(h.Methods, "icmp")
		}
		// ARP is the last word on the local segment; elsewhere, a host
		// that drops pings may still answer a connection.
		if !alive && st.opts.TCPProbe && !(onLink && st.opts.ARP) && ctx.Err() == nil {
			if took, ok := tcpAlive(ctx, ip, st.opts.timeout()); ok {
				alive = true
				h.LatencyMs = ms(took)
				h.Methods = append(h.Methods, "tcp")
			}
		}
	}
	if !alive {
		return false
	}
	h.Vendor = VendorOf(h.MAC)
	h.RandomMAC = IsRandomMAC(h.MAC)
	h.IsGateway = st.ln.gateways[ip]
	st.mu.Lock()
	st.hosts[ip] = h
	st.applyDiscovery(ip, h)
	classify(h)
	c := cloneHost(h)
	st.mu.Unlock()
	st.alive.Add(1)
	st.emit(ScanEvent{Type: "host", Host: &c})
	return true
}

// tcpAlive tries a few common ports at once: a connection, or a refusal,
// proves the host is there.
func tcpAlive(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		took time.Duration
		ok   bool
	}
	out := make(chan result, len(aliveProbePorts))
	for _, port := range aliveProbePorts {
		go func() {
			conn, took, err := dialPort(ctx, ip, port, timeout)
			if conn != nil {
				conn.Close()
			}
			out <- result{took, err == nil || isRefused(err)}
		}()
	}
	for range aliveProbePorts {
		if r := <-out; r.ok {
			return r.took, true
		}
	}
	return 0, false
}

// profile learns what it can about a host that is up.
func (st *scanState) profile(ctx context.Context, ip netip.Addr) {
	opts := st.opts
	timeout := opts.timeout()

	if opts.ResolveNames {
		var (
			wg       sync.WaitGroup
			dnsName  string
			mdnsName string
			nb       *NetBIOSInfo
		)
		wg.Add(3)
		go func() { defer wg.Done(); dnsName = reverseDNS(ctx, ip, 2*time.Second) }()
		go func() { defer wg.Done(); nb = netbiosStatus(ctx, ip, max(timeout, time.Second)) }()
		go func() { defer wg.Done(); mdnsName = mdnsReverse(ctx, ip, max(timeout, 900*time.Millisecond)) }()
		wg.Wait()
		st.update(ip, func(h *Host) {
			if mdnsName != "" {
				h.Names = append(h.Names, NameEntry{Name: mdnsName, Source: "mdns"})
			}
			if nb != nil {
				h.NetBIOS = nb
				if nb.Name != "" {
					h.Names = append(h.Names, NameEntry{Name: nb.Name, Source: "netbios"})
				}
				if h.MAC == "" && nb.MAC != "" {
					h.MAC, h.Vendor, h.RandomMAC = nb.MAC, VendorOf(nb.MAC), IsRandomMAC(nb.MAC)
				}
			}
			if dnsName != "" {
				h.Names = append(h.Names, NameEntry{Name: dnsName, Source: "dns"})
			}
		})
	}
	if ctx.Err() != nil {
		return
	}

	if len(st.ports) > 0 {
		var lastEmit atomic.Int64
		lastEmit.Store(time.Now().UnixNano())
		scanPorts(ctx, ip, st.ports, timeout, opts.PortConcurrency, func(p Port) {
			st.mu.Lock()
			h := st.hosts[ip]
			h.Ports = append(h.Ports, p)
			sortPorts(h.Ports)
			if h.LatencyMs < 0 {
				h.LatencyMs = p.LatencyMs
			}
			st.mu.Unlock()
			// Show ports as they come, without flooding the page.
			if now := time.Now().UnixNano(); now-lastEmit.Load() > int64(400*time.Millisecond) {
				lastEmit.Store(now)
				st.update(ip, func(*Host) {})
			}
		}, nil)
		st.update(ip, func(h *Host) { h.PortsDone = true })
	}
	if ctx.Err() != nil {
		return
	}

	// What answers on the open ports.
	st.mu.Lock()
	open := append([]Port(nil), st.hosts[ip].Ports...)
	st.mu.Unlock()
	hasPort := func(n int) bool {
		for _, p := range open {
			if p.Port == n {
				return true
			}
		}
		return false
	}
	var wg sync.WaitGroup
	var smb *SMBInfo
	if (opts.OSDetect || opts.Banners) && hasPort(445) {
		wg.Add(1)
		go func() { defer wg.Done(); smb = smbProbe(ctx, ip, max(timeout, 1500*time.Millisecond)) }()
	}
	if opts.Banners && len(open) > 0 {
		limit := make(chan struct{}, 6)
		for i := range open {
			if i >= 64 {
				break
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				limit <- struct{}{}
				defer func() { <-limit }()
				probeService(ctx, ip, &open[i], timeout)
			}()
		}
	}
	wg.Wait()
	st.update(ip, func(h *Host) {
		if opts.Banners {
			// Keep ports found since the copy was taken.
			byPort := map[int]Port{}
			for _, p := range open {
				byPort[p.Port] = p
			}
			for i, p := range h.Ports {
				if probed, ok := byPort[p.Port]; ok {
					h.Ports[i] = probed
				}
			}
		}
		if smb != nil {
			h.SMB = smb
			name := smb.DNSName
			if name == "" {
				name = smb.ComputerName
			}
			if name != "" {
				h.Names = append(h.Names, NameEntry{Name: name, Source: "smb"})
			}
		}
		h.Done = true
	})
}

func cloneHost(h *Host) Host {
	c := *h
	c.Names = append([]NameEntry{}, h.Names...)
	c.Methods = append([]string{}, h.Methods...)
	c.Ports = append([]Port{}, h.Ports...)
	c.Services = append([]MDNSService{}, h.Services...)
	c.OS.Evidence = append([]Evidence{}, h.OS.Evidence...)
	return c
}

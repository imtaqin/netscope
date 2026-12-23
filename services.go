package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"

	"github.com/egoist/mygo"

	"netscope/internal/engine"
	"netscope/internal/store"
)

var (
	libOnce sync.Once
	libVal  *store.Store
	libErr  error
)

// lib opens the app's data on first use: not in main, which also runs to
// generate the TypeScript client.
func lib() (*store.Store, error) {
	libOnce.Do(func() {
		dir, err := mygo.App.Path(mygo.PathUserData)
		if err != nil {
			libErr = err
			return
		}
		libVal, libErr = store.Open(dir)
	})
	return libVal, libErr
}

// sender serializes the values several goroutines stream to one channel.
type sender[T any] struct {
	mu sync.Mutex
	ch *mygo.Channel[T]
}

func (s *sender[T]) send(v T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ch.Send(v) // fails once the page stopped listening, which also cancels the call
}

// Scanner finds and profiles the devices of a network.
type Scanner struct{}

// Interfaces lists this machine's network adapters, the primary one first.
func (Scanner) Interfaces() ([]engine.Interface, error) { return engine.Interfaces() }

// Presets lists the sets of ports a scan offers.
func (Scanner) Presets() []engine.PortPreset { return engine.PortPresets() }

// Describe counts the addresses of a target expression.
func (Scanner) Describe(targets string) engine.TargetInfo { return engine.DescribeTargets(targets) }

// Start runs a scan, streaming its progress and the hosts it finds, and
// returns the saved result. Canceling the call ends the scan early and
// still returns what was found.
func (Scanner) Start(ctx context.Context, opts engine.ScanOptions, events *mygo.Channel[engine.ScanEvent]) (store.ScanDetail, error) {
	st, err := lib()
	if err != nil {
		return store.ScanDetail{}, err
	}
	win := mygo.CallerWindow(ctx)
	out := &sender[engine.ScanEvent]{ch: events}
	// The scan outlives a canceled call just long enough to wrap up.
	scanCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	summary, hosts, err := engine.Scan(scanCtx, opts, func(ev engine.ScanEvent) {
		if ev.Host != nil {
			st.Annotate(ev.Host)
		}
		if ev.Type == "progress" && win != nil && ev.Total > 0 {
			win.SetProgressBar(mygo.ProgressBar{Value: max(0.02, float64(ev.Scanned)/float64(ev.Total)*0.7+progressOf(ev)*0.3)})
		}
		out.send(ev)
	})
	if win != nil {
		win.SetProgressBar(mygo.ProgressBar{})
	}
	if err != nil {
		return store.ScanDetail{}, err
	}
	if hosts == nil {
		hosts = []engine.Host{}
	}
	if err := st.RecordScan(&summary, hosts); err != nil {
		return store.ScanDetail{Summary: summary, Hosts: hosts}, fmt.Errorf("the scan finished but could not be saved: %w", err)
	}
	return store.ScanDetail{Summary: summary, Hosts: hosts}, nil
}

func progressOf(ev engine.ScanEvent) float64 {
	if ev.Alive == 0 {
		return 0
	}
	return float64(ev.Profiled) / float64(ev.Alive)
}

// Tools are the standalone network tools.
type Tools struct{}

// Ping pings a host count times (0: until canceled), streaming the replies.
func (Tools) Ping(ctx context.Context, host string, count, intervalMs, timeoutMs, size int, replies *mygo.Channel[engine.PingReply]) (engine.PingStats, error) {
	scanCtx, cancel := detach(ctx)
	defer cancel()
	return engine.PingStream(scanCtx, host, count, intervalMs, timeoutMs, size, func(r engine.PingReply) { replies.Send(r) })
}

// Traceroute streams the routers on the way to a host.
func (Tools) Traceroute(ctx context.Context, host string, maxHops, timeoutMs int, hops *mygo.Channel[engine.Hop]) error {
	return engine.Traceroute(ctx, host, maxHops, timeoutMs, func(h engine.Hop) { hops.Send(h) })
}

// PortScan scans the ports of one host, streaming the open ones.
func (Tools) PortScan(ctx context.Context, opts engine.PortScanOptions, events *mygo.Channel[engine.PortScanEvent]) (engine.PortScanResult, error) {
	out := &sender[engine.PortScanEvent]{ch: events}
	scanCtx, cancel := detach(ctx)
	defer cancel()
	return engine.PortScan(scanCtx, opts, out.send)
}

// detach returns a context that ends when ctx does, but whose end does
// not fail the call: a canceled scan still returns what it found.
func detach(ctx context.Context) (context.Context, context.CancelFunc) {
	c, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, cancel)
	return c, func() { stop(); cancel() }
}

// DNSLookup asks a DNS server (empty: the system's) for records.
func (Tools) DNSLookup(ctx context.Context, name string, types []string, server string) (engine.DNSResult, error) {
	return engine.DNSLookup(ctx, name, types, server)
}

// SystemDNS returns the DNS server the machine uses.
func (Tools) SystemDNS() string { return engine.SystemDNS() }

// Whois looks up a domain, an address or an AS number.
func (Tools) Whois(ctx context.Context, query string) ([]engine.WhoisSection, error) {
	return engine.Whois(ctx, query)
}

// WakeOnLAN sends the magic packet for a MAC address and returns how many
// packets went out.
func (Tools) WakeOnLAN(mac string) (int, error) { return engine.WakeOnLAN(mac) }

// Subnet describes the network of an address and prefix.
func (Tools) Subnet(spec string) (engine.SubnetInfo, error) { return engine.SubnetCalc(spec) }

// InspectHTTP requests a URL and reports the response and certificate.
func (Tools) InspectHTTP(ctx context.Context, url string) (engine.HTTPReport, error) {
	return engine.InspectHTTP(ctx, url)
}

// PublicIP returns the address this network reaches the internet from.
func (Tools) PublicIP(ctx context.Context) (string, error) { return engine.PublicIP(ctx) }

// ARPTable returns the system's neighbor cache.
func (Tools) ARPTable() ([]engine.ARPEntry, error) { return engine.ARPTable() }

// Discover browses mDNS and UPnP for devices that advertise themselves.
func (Tools) Discover(ctx context.Context) []engine.Discovered { return engine.Discover(ctx) }

// Library is what the app remembers: devices, scans and settings.
type Library struct{}

// Devices lists the devices seen so far.
func (Library) Devices() ([]store.Device, error) {
	st, err := lib()
	if err != nil {
		return nil, err
	}
	return st.Devices(), nil
}

// UpdateDevice changes the name, kind, notes and flags of a device.
func (Library) UpdateDevice(key string, patch store.DevicePatch) (store.Device, error) {
	st, err := lib()
	if err != nil {
		return store.Device{}, err
	}
	return st.UpdateDevice(key, patch)
}

// ForgetDevice removes a device from the inventory.
func (Library) ForgetDevice(key string) error {
	st, err := lib()
	if err != nil {
		return err
	}
	return st.ForgetDevice(key)
}

// History lists the saved scans, newest first.
func (Library) History() ([]engine.ScanSummary, error) {
	st, err := lib()
	if err != nil {
		return nil, err
	}
	return st.History(), nil
}

// LoadScan reads a saved scan.
func (Library) LoadScan(id string) (store.ScanDetail, error) {
	st, err := lib()
	if err != nil {
		return store.ScanDetail{}, err
	}
	return st.LoadScan(id)
}

// DeleteScan removes a saved scan.
func (Library) DeleteScan(id string) error {
	st, err := lib()
	if err != nil {
		return err
	}
	return st.DeleteScan(id)
}

// ClearHistory removes every saved scan.
func (Library) ClearHistory() error {
	st, err := lib()
	if err != nil {
		return err
	}
	return st.ClearHistory()
}

// ClearDevices empties the inventory.
func (Library) ClearDevices() error {
	st, err := lib()
	if err != nil {
		return err
	}
	return st.ClearDevices()
}

// Settings returns the user's settings.
func (Library) Settings() (store.Settings, error) {
	st, err := lib()
	if err != nil {
		return store.DefaultSettings(), err
	}
	return st.Settings(), nil
}

// DefaultSettings returns the settings of a new installation.
func (Library) DefaultSettings() store.Settings { return store.DefaultSettings() }

// SaveSettings stores the user's settings and applies the theme.
func (Library) SaveSettings(s store.Settings) error {
	st, err := lib()
	if err != nil {
		return err
	}
	applyTheme(s.Theme)
	return st.SaveSettings(s)
}

// Export asks where to save a report of hosts in the given format (csv,
// json or html) and writes it. It returns the path, or "" when the user
// canceled.
func (Library) Export(ctx context.Context, format, title string, hosts []engine.Host) (string, error) {
	st, err := lib()
	if err != nil {
		return "", err
	}
	return exportHosts(ctx, st, format, title, hosts)
}

func applyTheme(theme string) {
	switch theme {
	case "dark":
		mygo.Theme.SetSource(mygo.ThemeDark)
	case "light":
		mygo.Theme.SetSource(mygo.ThemeLight)
	default:
		mygo.Theme.SetSource(mygo.ThemeSystem)
	}
}

// System reaches the desktop around the app.
type System struct{}

// AppInfo describes the app and the machine it runs on.
type AppInfo struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	GoVersion string `json:"goVersion"`
	DataDir   string `json:"dataDir"`
}

// Info describes the app and the machine.
func (System) Info() AppInfo {
	host, _ := os.Hostname()
	info := AppInfo{Name: mygo.App.Name(), Version: mygo.App.Version(), Hostname: host,
		OS: runtime.GOOS, Arch: runtime.GOARCH, GoVersion: runtime.Version()}
	if st, err := lib(); err == nil {
		info.DataDir = st.Dir()
	}
	return info
}

// OpenURL opens an http or https URL in the default browser.
func (System) OpenURL(url string) error {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return errors.New("only web addresses can be opened")
	}
	return mygo.Shell.OpenExternal(url)
}

// OpenRDP starts a Remote Desktop session to a host.
func (System) OpenRDP(host string) error {
	if !engine.ValidHost(host) {
		return errors.New("not a host name or an address")
	}
	if runtime.GOOS == "windows" {
		return exec.Command("mstsc.exe", "/v:"+host).Start()
	}
	return mygo.Shell.OpenExternal("rdp://full%20address=s:" + host)
}

// OpenSSH opens a terminal with an SSH session to a host.
func (System) OpenSSH(host, user string) error {
	if !engine.ValidHost(host) || (user != "" && !engine.ValidHost(user)) {
		return errors.New("not a host name or an address")
	}
	target := host
	if user != "" {
		target = user + "@" + host
	}
	if runtime.GOOS == "windows" {
		return exec.Command("cmd.exe", "/c", "start", "SSH "+host, "cmd.exe", "/k", "ssh", target).Start()
	}
	return mygo.Shell.OpenExternal("ssh://" + target)
}

// OpenShare shows the shared folders of a host in the file manager.
func (System) OpenShare(host string) error {
	if !engine.ValidHost(host) {
		return errors.New("not a host name or an address")
	}
	if runtime.GOOS == "windows" {
		return exec.Command("explorer.exe", `\\`+host).Start()
	}
	return mygo.Shell.OpenExternal("smb://" + host)
}

// OpenDataDir shows the app's data directory in the file manager.
func (System) OpenDataDir() error {
	st, err := lib()
	if err != nil {
		return err
	}
	return mygo.Shell.OpenPath(st.Dir())
}

// Reveal shows a file the app wrote in the file manager.
func (System) Reveal(path string) error { return mygo.Shell.RevealItem(path) }

// Notify shows a desktop notification that brings the app forward when
// clicked.
func (System) Notify(ctx context.Context, title, body string) error {
	win := mygo.CallerWindow(ctx)
	n := mygo.NewNotification(mygo.NotificationOptions{Title: title, Body: body})
	n.OnClick(func() {
		if win != nil {
			win.Show()
			win.Focus()
		}
	})
	return n.Show()
}

// Package engine is the network engine of NetScope: host discovery, name
// resolution, port and service scanning, OS and device fingerprinting, and
// the standalone network tools. It has no UI and no cgo.
package engine

import "time"

// NameEntry is a name a host is known by, and where it came from.
type NameEntry struct {
	Name   string `json:"name"`
	Source string `json:"source"` // dns, netbios, mdns, upnp, smb, self
}

// Evidence is one observation that supports an OS or device guess.
type Evidence struct {
	Source string `json:"source"`
	Detail string `json:"detail"`
	Weight int    `json:"weight"`
}

// OSGuess is the operating system a host most likely runs.
type OSGuess struct {
	Family     string     `json:"family"` // windows, linux, macos, ios, android, bsd, network, embedded, unknown
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	Confidence int        `json:"confidence"` // 0 to 100
	Evidence   []Evidence `json:"evidence"`
}

// TLSInfo describes the certificate a TLS service presented.
type TLSInfo struct {
	Version    string   `json:"version"`
	Cipher     string   `json:"cipher"`
	Subject    string   `json:"subject"`
	Issuer     string   `json:"issuer"`
	SANs       []string `json:"sans"`
	NotBefore  string   `json:"notBefore"`
	NotAfter   string   `json:"notAfter"`
	DaysLeft   int      `json:"daysLeft"`
	Expired    bool     `json:"expired"`
	SelfSigned bool     `json:"selfSigned"`
}

// HTTPInfo describes the answer of an HTTP service to GET /.
type HTTPInfo struct {
	Status    int    `json:"status"`
	Server    string `json:"server"`
	Title     string `json:"title"`
	PoweredBy string `json:"poweredBy"`
	Location  string `json:"location"`
	Auth      string `json:"auth"`
}

// Port is an open port of a host and what answers on it.
type Port struct {
	Port      int       `json:"port"`
	Proto     string    `json:"proto"` // tcp or udp
	Service   string    `json:"service"`
	Product   string    `json:"product"`
	Version   string    `json:"version"`
	Banner    string    `json:"banner"`
	LatencyMs float64   `json:"latencyMs"`
	TLS       *TLSInfo  `json:"tls"`
	HTTP      *HTTPInfo `json:"http"`
}

// NetBIOSInfo is what a host answered to a NetBIOS node status query.
type NetBIOSInfo struct {
	Name       string `json:"name"`
	Workgroup  string `json:"workgroup"`
	MAC        string `json:"mac"`
	FileServer bool   `json:"fileServer"`
}

// SMBInfo is what a host told while negotiating SMB2 and NTLM.
type SMBInfo struct {
	Dialect         string `json:"dialect"`
	SigningRequired bool   `json:"signingRequired"`
	ComputerName    string `json:"computerName"`
	Domain          string `json:"domain"`
	DNSName         string `json:"dnsName"`
	DNSDomain       string `json:"dnsDomain"`
	OSVersion       string `json:"osVersion"` // major.minor.build
	OSName          string `json:"osName"`
	SystemTime      string `json:"systemTime"`
}

// UPnPInfo is what a host announced over SSDP and its device description.
type UPnPInfo struct {
	FriendlyName    string   `json:"friendlyName"`
	Manufacturer    string   `json:"manufacturer"`
	ModelName       string   `json:"modelName"`
	ModelNumber     string   `json:"modelNumber"`
	Description     string   `json:"description"`
	DeviceType      string   `json:"deviceType"`
	Server          string   `json:"server"`
	Location        string   `json:"location"`
	PresentationURL string   `json:"presentationUrl"`
	Targets         []string `json:"targets"`
}

// MDNSService is a service a host advertises with mDNS (Bonjour).
type MDNSService struct {
	Type     string            `json:"type"`
	Instance string            `json:"instance"`
	Host     string            `json:"host"`
	Port     int               `json:"port"`
	TXT      map[string]string `json:"txt"`
}

// Host is a device found on the network and everything learned about it.
type Host struct {
	IP         string        `json:"ip"`
	IPNum      uint32        `json:"ipNum"` // the address as a number, to sort by
	MAC        string        `json:"mac"`
	Vendor     string        `json:"vendor"`
	RandomMAC  bool          `json:"randomMac"` // a locally administered (private) address
	Hostname   string        `json:"hostname"`
	Names      []NameEntry   `json:"names"`
	LatencyMs  float64       `json:"latencyMs"` // -1 when unknown
	TTL        int           `json:"ttl"`
	Methods    []string      `json:"methods"` // how it was found: arp, icmp, tcp, mdns, ssdp
	OS         OSGuess       `json:"os"`
	DeviceType string        `json:"deviceType"`
	Model      string        `json:"model"`
	Ports      []Port        `json:"ports"`
	PortsDone  bool          `json:"portsDone"`
	NetBIOS    *NetBIOSInfo  `json:"netbios"`
	SMB        *SMBInfo      `json:"smb"`
	UPnP       *UPnPInfo     `json:"upnp"`
	Services   []MDNSService `json:"services"`
	IsGateway  bool          `json:"isGateway"`
	IsSelf     bool          `json:"isSelf"`
	Done       bool          `json:"done"` // profiling finished

	// Set by the app from its inventory, not by the engine.
	Key       string `json:"key"`
	IsNew     bool   `json:"isNew"`
	FirstSeen string `json:"firstSeen"`
}

// ScanOptions says what a scan covers and how deep it goes.
type ScanOptions struct {
	Targets         string `json:"targets"`      // CIDRs, ranges, addresses and names
	ARP             bool   `json:"arp"`          // find hosts of the local segment by ARP
	Ping            bool   `json:"ping"`         // ICMP echo
	TCPProbe        bool   `json:"tcpProbe"`     // try common ports on hosts that don't answer
	ResolveNames    bool   `json:"resolveNames"` // DNS, NetBIOS and mDNS names
	Discovery       bool   `json:"discovery"`    // mDNS and SSDP/UPnP browsing
	PortPreset      string `json:"portPreset"`   // none, quick, standard, wellknown, extended, all, custom
	CustomPorts     string `json:"customPorts"`  // "22,80,8000-8100"
	Banners         bool   `json:"banners"`      // service and version detection
	OSDetect        bool   `json:"osDetect"`     // OS fingerprinting
	TimeoutMs       int    `json:"timeoutMs"`
	Concurrency     int    `json:"concurrency"`     // hosts probed at once
	PortConcurrency int    `json:"portConcurrency"` // ports probed at once per host
}

// DefaultScanOptions is a balanced scan of the local network.
func DefaultScanOptions() ScanOptions {
	return ScanOptions{
		ARP: true, Ping: true, TCPProbe: true, ResolveNames: true, Discovery: true,
		PortPreset: "quick", Banners: true, OSDetect: true,
		TimeoutMs: 700, Concurrency: 256, PortConcurrency: 200,
	}
}

func (o *ScanOptions) normalize() {
	if o.TimeoutMs < 100 {
		o.TimeoutMs = 700
	}
	o.TimeoutMs = min(o.TimeoutMs, 10000)
	if o.Concurrency < 1 {
		o.Concurrency = 256
	}
	o.Concurrency = min(o.Concurrency, 1024)
	if o.PortConcurrency < 1 {
		o.PortConcurrency = 200
	}
	o.PortConcurrency = min(o.PortConcurrency, 1000)
	if o.PortPreset == "" {
		o.PortPreset = "none"
	}
	if !o.ARP && !o.Ping && !o.TCPProbe {
		o.ARP, o.Ping = true, true
	}
}

func (o ScanOptions) timeout() time.Duration { return time.Duration(o.TimeoutMs) * time.Millisecond }

// ScanEvent is one step of a running scan, streamed to the page.
type ScanEvent struct {
	Type     string `json:"type"`  // phase, progress, host, log
	Phase    string `json:"phase"` // discovery, profiling, done
	Message  string `json:"message"`
	Scanned  int    `json:"scanned"`
	Total    int    `json:"total"`
	Alive    int    `json:"alive"`
	Profiled int    `json:"profiled"`
	Host     *Host  `json:"host"`
}

// ScanSummary is the outcome of a scan.
type ScanSummary struct {
	ID         string `json:"id"`
	Targets    string `json:"targets"`
	StartedAt  string `json:"startedAt"`
	DurationMs int64  `json:"durationMs"`
	Scanned    int    `json:"scanned"`
	Alive      int    `json:"alive"`
	OpenPorts  int    `json:"openPorts"`
	NewDevices int    `json:"newDevices"`
	Canceled   bool   `json:"canceled"`
	Preset     string `json:"preset"`
}

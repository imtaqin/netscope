package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// tcpServices names the services usually found on TCP ports.
var tcpServices = map[int]string{
	7: "echo", 9: "discard", 13: "daytime", 17: "qotd", 19: "chargen", 20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet",
	25: "smtp", 37: "time", 43: "whois", 49: "tacacs", 53: "dns", 70: "gopher", 79: "finger", 80: "http", 81: "http-alt",
	82: "http-alt", 83: "http-alt", 88: "kerberos", 102: "s7comm", 106: "pop3pw", 110: "pop3", 111: "rpcbind", 113: "ident",
	119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns", 139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp",
	199: "smux", 264: "bgmp", 311: "asip-webadmin", 389: "ldap", 427: "svrloc", 443: "https", 444: "snpp", 445: "microsoft-ds",
	464: "kpasswd", 465: "smtps", 500: "isakmp", 502: "modbus", 512: "exec", 513: "login", 514: "shell", 515: "printer",
	520: "rip", 523: "ibm-db2", 524: "ncp", 541: "fortinet-mgmt", 543: "klogin", 544: "kshell", 548: "afp", 554: "rtsp",
	563: "nntps", 587: "submission", 593: "http-rpc-epmap", 623: "ipmi", 625: "apple-xsrvr-admin", 631: "ipp", 636: "ldaps",
	646: "ldp", 666: "doom", 783: "spamassassin", 787: "qsc", 800: "mdbs-daemon", 808: "ccproxy-http", 843: "flash-policy",
	873: "rsync", 880: "http-alt", 888: "accessbuilder", 902: "vmware-auth", 912: "vmware-auth", 981: "https-alt", 989: "ftps-data",
	990: "ftps", 992: "telnets", 993: "imaps", 995: "pop3s", 999: "garcon", 1000: "cadlock", 1023: "netvenuechat",
	1024: "kdm", 1025: "msrpc", 1026: "msrpc", 1027: "msrpc", 1028: "msrpc", 1029: "msrpc", 1080: "socks", 1099: "rmiregistry",
	1110: "nfsd-status", 1194: "openvpn", 1214: "fasttrack", 1241: "nessus", 1311: "dell-openmanage", 1337: "waste",
	1352: "lotusnotes", 1400: "sonos", 1433: "ms-sql-s", 1434: "ms-sql-m", 1443: "https-alt", 1494: "citrix-ica", 1500: "vlsi-lm",
	1521: "oracle", 1583: "pervasive", 1604: "citrix", 1688: "kms", 1720: "h323", 1723: "pptp", 1741: "ciscoworks",
	1755: "wms", 1801: "msmq", 1812: "radius", 1883: "mqtt", 1900: "upnp", 1935: "rtmp", 1984: "bigbrother", 2000: "cisco-sccp",
	2001: "dc", 2002: "globe", 2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2086: "whm", 2087: "whm-ssl", 2095: "webmail",
	2096: "webmail-ssl", 2100: "amiganetfs", 2121: "ftp-alt", 2181: "zookeeper", 2222: "ssh-alt", 2223: "rockwell-csp", 2323: "telnet-alt",
	2375: "docker", 2376: "docker-tls", 2379: "etcd", 2380: "etcd-peer", 2404: "iec-104", 2483: "oracle", 2484: "oracle-ssl",
	2525: "smtp-alt", 2601: "zebra", 2638: "sybase", 2869: "icslap", 2967: "symantec-av", 3000: "http-dev", 3001: "http-dev",
	3050: "firebird", 3128: "squid-http", 3260: "iscsi", 3268: "globalcat-ldap", 3269: "globalcat-ldaps", 3283: "apple-remote-desktop",
	3300: "ceph", 3306: "mysql", 3333: "dec-notes", 3389: "ms-wbt-server", 3478: "stun", 3493: "nut", 3632: "distccd", 3689: "daap",
	3690: "svn", 3702: "ws-discovery", 3780: "nexpose", 3784: "bfd", 3986: "mapper-ws", 4000: "remoteanything", 4040: "http-dev",
	4045: "lockd", 4190: "sieve", 4200: "http-dev", 4242: "vrml", 4343: "https-alt", 4369: "epmd", 4443: "https-alt", 4444: "krb524",
	4567: "tram", 4662: "edonkey", 4786: "cisco-smart-install", 4848: "glassfish", 4899: "radmin", 5000: "upnp", 5001: "commplex-link",
	5003: "filemaker", 5004: "rtp", 5005: "rtp", 5009: "airport-admin", 5050: "mmcc", 5051: "ida-agent", 5060: "sip", 5061: "sips",
	5080: "http-alt", 5101: "admdog", 5120: "barracuda-bbs", 5190: "aol", 5222: "xmpp-client", 5223: "apns", 5269: "xmpp-server",
	5280: "xmpp-bosh", 5353: "mdns", 5357: "wsdapi", 5400: "pcduo", 5432: "postgresql", 5480: "vmware-vami", 5500: "hotline",
	5555: "adb", 5556: "freeciv", 5601: "kibana", 5631: "pcanywheredata", 5666: "nrpe", 5672: "amqp", 5683: "coap", 5800: "vnc-http",
	5900: "vnc", 5901: "vnc-1", 5902: "vnc-2", 5938: "teamviewer", 5984: "couchdb", 5985: "winrm", 5986: "winrm-ssl", 6000: "x11",
	6001: "x11-1", 6379: "redis", 6443: "kubernetes", 6466: "androidtv-remote", 6467: "androidtv-pairing", 6514: "syslog-tls",
	6543: "pgbouncer", 6566: "sane", 6646: "mcafee", 6666: "irc", 6667: "irc", 6697: "ircs", 6881: "bittorrent", 6969: "acmsoda",
	7000: "airplay", 7001: "afs3-callback", 7070: "realserver", 7100: "airplay-mirror", 7443: "https-alt", 7547: "cwmp",
	7625: "homekit", 7676: "imqbrokerd", 7680: "delivery-optimization", 7777: "cbt", 8000: "http-alt", 8001: "samsung-tv",
	8002: "samsung-tv-ssl", 8006: "proxmox", 8008: "http-chromecast", 8009: "castv2", 8010: "http-alt", 8020: "http-alt",
	8042: "fs-agent", 8060: "roku-ecp", 8069: "odoo", 8080: "http-proxy", 8081: "http-alt", 8082: "http-alt", 8083: "http-alt",
	8086: "influxdb", 8088: "http-alt", 8089: "splunkd", 8090: "http-alt", 8096: "jellyfin", 8112: "deluge", 8123: "home-assistant",
	8126: "http-alt", 8181: "http-alt", 8200: "vault", 8222: "vmware-fdm", 8291: "winbox", 8333: "bitcoin", 8384: "syncthing",
	8443: "https-alt", 8500: "consul", 8554: "rtsp-alt", 8600: "asterix", 8649: "ganglia", 8728: "routeros-api", 8729: "routeros-api-ssl",
	8800: "http-alt", 8834: "nessus", 8880: "http-alt", 8883: "mqtt-tls", 8888: "http-alt", 8899: "ospf-lite", 9000: "http-alt",
	9001: "tor-orport", 9009: "pichat", 9042: "cassandra", 9050: "tor-socks", 9080: "http-alt", 9090: "prometheus", 9091: "transmission",
	9092: "kafka", 9100: "jetdirect", 9101: "jetdirect", 9102: "jetdirect", 9117: "jackett", 9200: "elasticsearch", 9295: "ps-remoteplay",
	9300: "elasticsearch-transport", 9418: "git", 9443: "https-alt", 9500: "ismserver", 9595: "pds", 9600: "omron-fins", 9876: "sd",
	9898: "monkeycom", 9981: "tvheadend", 9999: "abyss", 10000: "webmin", 10001: "scp-config", 10050: "zabbix-agent", 10051: "zabbix-server",
	10243: "wmp-sharing", 10250: "kubelet", 11211: "memcached", 12345: "netbus", 13720: "netbackup", 15672: "rabbitmq-mgmt",
	16992: "intel-amt", 16993: "intel-amt-ssl", 17500: "dropbox-lan", 18080: "http-alt", 19132: "minecraft-bedrock", 20000: "dnp3",
	22000: "syncthing", 25565: "minecraft", 27015: "steam", 27017: "mongodb", 27036: "steam-streaming", 28017: "mongodb-http",
	30000: "ndmps", 32400: "plex", 32469: "plex-dlna", 34567: "dvr-xmeye", 37777: "dahua-dvr", 44818: "ethernet-ip", 47808: "bacnet",
	49152: "upnp-alt", 49153: "upnp-alt", 49154: "msrpc", 49155: "msrpc", 49156: "msrpc", 49157: "msrpc", 50000: "ibm-db2",
	50070: "hadoop-namenode", 51413: "transmission-peer", 55443: "https-alt", 62078: "iphone-sync",
}

var quickPorts = []int{21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 515, 548, 554, 631, 993, 995, 1433, 1883,
	3306, 3389, 5000, 5357, 5432, 5555, 5900, 7000, 8000, 8008, 8009, 8080, 8443, 8291, 9100, 32400, 62078}

// ServiceName names the service usually found on a TCP port, or "".
func ServiceName(port int) string { return tcpServices[port] }

// PortPreset is a named set of ports.
type PortPreset struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Count       int    `json:"count"`
}

// PortPresets lists the sets of ports a scan offers.
func PortPresets() []PortPreset {
	return []PortPreset{
		{"none", "No port scan", "Find hosts only", 0},
		{"quick", "Quick", "The ports that tell the most about a device", len(quickPorts)},
		{"standard", "Standard", "Every well-known service", len(tcpServices)},
		{"wellknown", "Well-known", "Ports 1–1024 and every known service", len(presetPorts("wellknown"))},
		{"extended", "Extended", "Ports 1–10000 and every known service", len(presetPorts("extended"))},
		{"all", "All ports", "Every TCP port, 1–65535", 65535},
		{"custom", "Custom", "The ports you list", 0},
	}
}

func presetPorts(id string) []int {
	set := map[int]bool{}
	add := func(lo, hi int) {
		for p := lo; p <= hi; p++ {
			set[p] = true
		}
	}
	switch id {
	case "quick":
		return append([]int(nil), quickPorts...)
	case "standard":
	case "wellknown":
		add(1, 1024)
	case "extended":
		add(1, 10000)
	case "all":
		add(1, 65535)
	default:
		return nil
	}
	for p := range tcpServices {
		set[p] = true
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// ParsePorts expands a list such as "22,80,443,8000-8100".
func ParsePorts(spec string) ([]int, error) {
	set := map[int]bool{}
	for _, f := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' || r == '\t' }) {
		lo, hi, isRange := strings.Cut(f, "-")
		a, err := strconv.Atoi(lo)
		if err != nil || a < 1 || a > 65535 {
			return nil, fmt.Errorf("%q is not a port", f)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil || b < 1 || b > 65535 {
				return nil, fmt.Errorf("%q is not a range of ports", f)
			}
			if b < a {
				a, b = b, a
			}
		}
		for p := a; p <= b; p++ {
			set[p] = true
		}
	}
	if len(set) == 0 {
		return nil, errors.New("list the ports to scan, as 22,80,443 or 8000-8100")
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// ResolvePorts returns the ports of a preset, or of the custom list.
func ResolvePorts(preset, custom string) ([]int, error) {
	switch preset {
	case "", "none":
		return nil, nil
	case "custom":
		return ParsePorts(custom)
	}
	ports := presetPorts(preset)
	if ports == nil {
		return nil, fmt.Errorf("unknown port preset %q", preset)
	}
	return ports, nil
}

// sockets limits the connections open at once across every scan, which
// keeps the machine clear of its limit of outgoing ports.
var sockets = make(chan struct{}, 1500)

// isRefused reports whether a connection failed because the host answered
// that nothing listens there, which also tells that the host is up.
func isRefused(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "refused")
}

// dialPort connects to a port once and tells how long it took.
func dialPort(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (net.Conn, time.Duration, error) {
	select {
	case sockets <- struct{}{}:
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}
	defer func() { <-sockets }()
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(ip, uint16(port)).String())
	return conn, time.Since(start), err
}

// PortCounts tells how the ports of a scan answered.
type PortCounts struct {
	Open     int `json:"open"`
	Closed   int `json:"closed"`
	Filtered int `json:"filtered"`
}

// scanPorts connects to each port and calls found for the open ones, as
// they are found. progress, if set, is called after each port.
func scanPorts(ctx context.Context, ip netip.Addr, ports []int, timeout time.Duration, workers int, found func(Port), progress func()) PortCounts {
	var (
		mu     sync.Mutex
		counts PortCounts
		wg     sync.WaitGroup
	)
	jobs := make(chan int)
	workers = max(1, min(workers, len(ports)))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				conn, took, err := dialPort(ctx, ip, port, timeout)
				mu.Lock()
				switch {
				case err == nil:
					counts.Open++
				case isRefused(err):
					counts.Closed++
				default:
					counts.Filtered++
				}
				mu.Unlock()
				if err == nil {
					conn.Close()
					found(Port{Port: port, Proto: "tcp", Service: ServiceName(port), LatencyMs: ms(took)})
				}
				if progress != nil {
					progress()
				}
			}
		}()
	}
feed:
	for _, p := range ports {
		select {
		case jobs <- p:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return counts
}

func ms(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000
}

func sortPorts(ports []Port) {
	sort.Slice(ports, func(a, b int) bool { return ports[a].Port < ports[b].Port })
}

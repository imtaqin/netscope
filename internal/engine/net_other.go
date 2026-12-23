//go:build !windows

package engine

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var (
	rePingTime = regexp.MustCompile(`time[=<]\s*([\d.]+)\s*ms`)
	rePingTTL  = regexp.MustCompile(`(?i)ttl=(\d+)`)
	rePingFrom = regexp.MustCompile(`(?i)from\s+(?:\S+\s+\()?(\d+\.\d+\.\d+\.\d+)`)
	reMAC      = regexp.MustCompile(`(?i)([0-9a-f]{1,2}(?::[0-9a-f]{1,2}){5})`)
)

// pingOnce runs the system's ping, which may send ICMP where this process
// may not.
func pingOnce(ip netip.Addr, timeout time.Duration, ttl, size int) PingResult {
	res := PingResult{}
	secs := max(int(timeout.Seconds()+0.999), 1)
	args := []string{"-n", "-c", "1"}
	if runtime.GOOS == "darwin" {
		args = append(args, "-W", strconv.Itoa(int(max(timeout.Milliseconds(), 1))))
		if ttl > 0 {
			args = append(args, "-m", strconv.Itoa(ttl))
		}
	} else {
		args = append(args, "-W", strconv.Itoa(secs))
		if ttl > 0 {
			args = append(args, "-t", strconv.Itoa(ttl))
		}
	}
	if size > 0 {
		args = append(args, "-s", strconv.Itoa(min(size, 1400)))
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+2*time.Second)
	defer cancel()
	start := time.Now()
	out, _ := exec.CommandContext(ctx, "ping", append(args, ip.String())...).CombinedOutput()
	res.RTT = time.Since(start)
	text := string(out)
	if m := rePingFrom.FindStringSubmatch(text); m != nil {
		res.From = m[1]
	}
	if m := rePingTTL.FindStringSubmatch(text); m != nil {
		res.TTL, _ = strconv.Atoi(m[1])
	}
	switch {
	case rePingTime.MatchString(text) && res.TTL > 0:
		ms, _ := strconv.ParseFloat(rePingTime.FindStringSubmatch(text)[1], 64)
		res.RTT = time.Duration(ms * float64(time.Millisecond))
		res.OK = true
	case strings.Contains(strings.ToLower(text), "time to live exceeded"):
		res.Expired = true
	case strings.Contains(strings.ToLower(text), "unreachable"):
		res.Error = "host unreachable"
	default:
		res.Error = "timed out"
	}
	return res
}

// arpResolve reads the neighbor cache after nudging the address, since
// only root may send ARP requests itself.
func arpResolve(ip, src netip.Addr) (string, bool) {
	if c, err := net.DialTimeout("udp4", net.JoinHostPort(ip.String(), "9"), 200*time.Millisecond); err == nil {
		c.Write([]byte{0})
		c.Close()
	}
	for range 4 {
		time.Sleep(120 * time.Millisecond)
		entries, _ := arpTable()
		for _, e := range entries {
			if e.IP == ip.String() {
				return e.MAC, true
			}
		}
	}
	return "", false
}

func arpTable() ([]ARPEntry, error) {
	var out []ARPEntry
	if data, err := os.ReadFile("/proc/net/arp"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Scan() // the header
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) >= 4 && f[3] != "00:00:00:00:00:00" && f[2] != "0x0" {
				out = append(out, ARPEntry{IP: f[0], MAC: strings.ToLower(f[3]), Type: "dynamic"})
			}
		}
		return out, nil
	}
	data, err := exec.Command("arp", "-an").Output()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		a, b := strings.Index(line, "("), strings.Index(line, ")")
		m := reMAC.FindString(line)
		if a < 0 || b < a || m == "" {
			continue
		}
		parts := strings.Split(m, ":")
		for i, p := range parts {
			if len(p) == 1 {
				parts[i] = "0" + p
			}
		}
		out = append(out, ARPEntry{IP: line[a+1 : b], MAC: strings.ToLower(strings.Join(parts, ":")), Type: "dynamic"})
	}
	return out, nil
}

func listInterfaces() ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	gwIface, gw := defaultRoute()
	var out []Interface
	for _, in := range ifs {
		it := Interface{
			Name: in.Name, Description: in.Name, MTU: in.MTU, Index: in.Index,
			Up: in.Flags&net.FlagUp != 0 && in.Flags&net.FlagRunning != 0,
		}
		if in.Flags&net.FlagLoopback != 0 {
			it.Type = "loopback"
		}
		if len(in.HardwareAddr) >= 6 {
			it.MAC = FormatMAC(in.HardwareAddr)
		}
		addrs, _ := in.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip4 := n.IP.To4(); ip4 != nil {
				if it.IP == "" {
					ones, _ := n.Mask.Size()
					it.IP, it.Prefix = ip4.String(), ones
				}
			} else {
				it.IPv6 = append(it.IPv6, n.IP.String())
			}
		}
		if in.Name == gwIface {
			it.Gateway = gw
		}
		out = append(out, it)
	}
	return out, nil
}

// defaultRoute returns the interface and gateway of the default route.
func defaultRoute() (iface, gateway string) {
	if out, err := exec.Command("ip", "-4", "route", "show", "default").Output(); err == nil {
		f := strings.Fields(string(out))
		for i := 0; i+1 < len(f); i++ {
			switch f[i] {
			case "via":
				gateway = f[i+1]
			case "dev":
				iface = f[i+1]
			}
		}
		return
	}
	if out, err := exec.Command("route", "-n", "get", "default").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
			switch k {
			case "gateway":
				gateway = strings.TrimSpace(v)
			case "interface":
				iface = strings.TrimSpace(v)
			}
		}
	}
	return
}

func windowsSelfName() string { return "" }

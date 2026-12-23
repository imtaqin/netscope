// Command nscli runs the engine from a terminal: a quick way to check a
// scan without the app.
//
//	go run ./tools/nscli            # scan the primary network
//	go run ./tools/nscli 10.0.0.0/24 standard
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"netscope/internal/engine"
)

func main() {
	ifaces, err := engine.Interfaces()
	if err != nil {
		fmt.Println("interfaces:", err)
		os.Exit(1)
	}
	target := ""
	for _, it := range ifaces {
		if it.IP == "" {
			continue
		}
		fmt.Printf("%-8s %-28s %-16s %-18s gw=%-15s up=%v primary=%v\n", it.Type, it.Name, it.IP, it.CIDR, it.Gateway, it.Up, it.Primary)
		if it.Primary {
			target = it.CIDR
		}
	}
	opts := engine.DefaultScanOptions()
	if len(os.Args) > 1 {
		target = os.Args[1]
	}
	if len(os.Args) > 2 {
		opts.PortPreset = os.Args[2]
	}
	if target == "" {
		fmt.Println("no network to scan")
		os.Exit(1)
	}
	opts.Targets = target
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	sum, hosts, err := engine.Scan(ctx, opts, func(ev engine.ScanEvent) {
		if ev.Type == "log" {
			fmt.Println("·", ev.Message)
		}
	})
	if err != nil {
		fmt.Println("scan:", err)
		os.Exit(1)
	}
	fmt.Printf("\n%d of %d up, %d open ports, %.1fs\n\n", sum.Alive, sum.Scanned, sum.OpenPorts, float64(sum.DurationMs)/1000)
	for _, h := range hosts {
		var ports []string
		for _, p := range h.Ports {
			s := fmt.Sprintf("%d/%s", p.Port, p.Service)
			if p.Product != "" {
				s += "[" + strings.TrimSpace(p.Product+" "+p.Version) + "]"
			}
			ports = append(ports, s)
		}
		fmt.Printf("%-15s %-17s %-26.26s %-22.22s %-9s %-30.30s %3d%% %6.1fms ttl=%-3d %s\n",
			h.IP, h.MAC, h.Vendor, h.Hostname, h.DeviceType, h.OS.Name, h.OS.Confidence, h.LatencyMs, h.TTL, strings.Join(h.Methods, ","))
		if len(ports) > 0 {
			fmt.Println("                ", strings.Join(ports, " "))
		}
		if h.Model != "" || len(h.Services) > 0 {
			fmt.Printf("                 model=%q mdns=%d upnp=%v\n", h.Model, len(h.Services), h.UPnP != nil)
		}
	}
}

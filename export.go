package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"os"
	"strings"
	"time"

	"github.com/egoist/mygo"

	"netscope/internal/engine"
	"netscope/internal/store"
)

type exportRow struct {
	engine.Host
	Name      string `json:"name"`
	Notes     string `json:"notes"`
	PortList  string `json:"-"`
	Latency   string `json:"-"`
	TypeLabel string `json:"-"`
}

func exportHosts(ctx context.Context, st *store.Store, format, title string, hosts []engine.Host) (string, error) {
	if len(hosts) == 0 {
		return "", errors.New("there is nothing to export yet")
	}
	ext := map[string]string{"csv": "csv", "json": "json", "html": "html"}[format]
	if ext == "" {
		return "", fmt.Errorf("unknown format %q", format)
	}
	known := map[string]store.Device{}
	for _, d := range st.Devices() {
		known[d.Key] = d
	}
	rows := make([]exportRow, 0, len(hosts))
	for _, h := range hosts {
		r := exportRow{Host: h, Name: h.Hostname, TypeLabel: h.DeviceType}
		if d, ok := known[store.KeyOf(&h)]; ok {
			r.Notes = d.Notes
			if d.CustomName != "" {
				r.Name = d.CustomName
			}
			if d.CustomType != "" {
				r.TypeLabel = d.CustomType
			}
		}
		var ports []string
		for _, p := range h.Ports {
			s := fmt.Sprint(p.Port)
			if p.Service != "" {
				s += "/" + p.Service
			}
			ports = append(ports, s)
		}
		r.PortList = strings.Join(ports, ", ")
		if h.LatencyMs >= 0 {
			r.Latency = fmt.Sprintf("%.1f ms", h.LatencyMs)
		}
		rows = append(rows, r)
	}

	var buf bytes.Buffer
	switch format {
	case "csv":
		buf.WriteString("\uFEFF") // so that Excel reads it as UTF-8
		w := csv.NewWriter(&buf)
		w.Write([]string{"IP", "Name", "Hostname", "MAC", "Vendor", "Type", "OS", "OS confidence", "Model", "Latency", "Open ports", "First seen", "Notes"})
		for _, r := range rows {
			w.Write([]string{r.IP, r.Name, r.Hostname, r.MAC, r.Vendor, r.TypeLabel, r.OS.Name,
				fmt.Sprintf("%d%%", r.OS.Confidence), r.Model, r.Latency, r.PortList, r.FirstSeen, r.Notes})
		}
		w.Flush()
	case "json":
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{"title": title, "exportedAt": time.Now().Format(time.RFC3339), "hosts": rows}); err != nil {
			return "", err
		}
	case "html":
		data := map[string]any{"Title": title, "When": time.Now().Format("2 January 2006, 15:04"), "Rows": rows}
		if err := reportTmpl.Execute(&buf, data); err != nil {
			return "", err
		}
	}

	path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
		Parent:      mygo.CallerWindow(ctx),
		Title:       "Export devices",
		DefaultPath: "netscope-" + time.Now().Format("2006-01-02-1504") + "." + ext,
		Filters:     []mygo.FileFilter{{Name: strings.ToUpper(ext) + " file", Extensions: []string{ext}}},
	})
	if err != nil || path == "" {
		return "", err
	}
	if !strings.HasSuffix(strings.ToLower(path), "."+ext) {
		path += "." + ext
	}
	return path, os.WriteFile(path, buf.Bytes(), 0o644)
}

var reportTmpl = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{{.Title}}</title>
<style>
body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#16202a;margin:40px;background:#fff}
h1{font-size:22px;margin:0 0 4px}
.meta{color:#5b6875;margin-bottom:24px}
table{border-collapse:collapse;width:100%}
th{text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#5b6875;border-bottom:2px solid #d9dee4;padding:8px 10px}
td{border-bottom:1px solid #e8ecf0;padding:8px 10px;vertical-align:top}
.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:13px}
.dim{color:#5b6875;font-size:12px}
</style></head><body>
<h1>{{.Title}}</h1>
<div class="meta">{{len .Rows}} devices · exported {{.When}} · NetScope</div>
<table><thead><tr><th>Address</th><th>Name</th><th>Hardware</th><th>Type</th><th>Operating system</th><th>Open ports</th></tr></thead><tbody>
{{range .Rows}}<tr>
<td class="mono">{{.IP}}<div class="dim">{{.Latency}}</div></td>
<td>{{.Name}}{{if .Notes}}<div class="dim">{{.Notes}}</div>{{end}}</td>
<td><span class="mono">{{.MAC}}</span><div class="dim">{{.Vendor}}</div></td>
<td>{{.TypeLabel}}{{if .Model}}<div class="dim">{{.Model}}</div>{{end}}</td>
<td>{{.OS.Name}}{{if .OS.Confidence}}<div class="dim">{{.OS.Confidence}}% confidence</div>{{end}}</td>
<td class="mono">{{.PortList}}</td>
</tr>{{end}}
</tbody></table></body></html>`))

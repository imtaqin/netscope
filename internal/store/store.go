// Package store keeps what NetScope remembers between runs: the devices
// it has seen, the scans it ran and the user's settings, as JSON files in
// the app's data directory.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"netscope/internal/engine"
)

// Device is a device the app has seen, with what the user said about it.
type Device struct {
	Key        string `json:"key"` // the MAC address, or "ip:<address>" without one
	MAC        string `json:"mac"`
	IP         string `json:"ip"` // where it was seen last
	Hostname   string `json:"hostname"`
	Vendor     string `json:"vendor"`
	DeviceType string `json:"deviceType"`
	OSName     string `json:"osName"`
	OSFamily   string `json:"osFamily"`
	CustomName string `json:"customName"`
	CustomType string `json:"customType"`
	Notes      string `json:"notes"`
	Favorite   bool   `json:"favorite"`
	Trusted    bool   `json:"trusted"`
	FirstSeen  string `json:"firstSeen"`
	LastSeen   string `json:"lastSeen"`
	Seen       int    `json:"seen"`
}

// DevicePatch changes what the user says about a device.
type DevicePatch struct {
	CustomName string `json:"customName"`
	CustomType string `json:"customType"`
	Notes      string `json:"notes"`
	Favorite   bool   `json:"favorite"`
	Trusted    bool   `json:"trusted"`
}

// Settings are the user's preferences.
type Settings struct {
	Theme             string             `json:"theme"` // system, dark, light
	View              string             `json:"view"`  // table, grid, map
	Scan              engine.ScanOptions `json:"scan"`
	Profile           string             `json:"profile"` // quick, balanced, deep, custom
	AutoRescanMinutes int                `json:"autoRescanMinutes"`
	NotifyNewDevices  bool               `json:"notifyNewDevices"`
	NotifyScanDone    bool               `json:"notifyScanDone"`
	ShowOffline       bool               `json:"showOffline"`
	KeepScans         int                `json:"keepScans"`
}

// DefaultSettings are the settings of a new installation.
func DefaultSettings() Settings {
	return Settings{
		Theme: "dark", View: "table", Scan: engine.DefaultScanOptions(), Profile: "balanced",
		NotifyNewDevices: true, NotifyScanDone: false, ShowOffline: false, KeepScans: 40,
	}
}

// ScanDetail is a saved scan: its summary and the hosts it found.
type ScanDetail struct {
	Summary engine.ScanSummary `json:"summary"`
	Hosts   []engine.Host      `json:"hosts"`
}

// Store reads and writes the app's data. Its methods may be called from
// any goroutine.
type Store struct {
	dir      string
	mu       sync.Mutex
	devices  map[string]*Device
	history  []engine.ScanSummary
	settings Settings
}

// Open loads the data in dir, creating it if needed.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "scans"), 0o755); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, devices: map[string]*Device{}, settings: DefaultSettings()}
	var list []*Device
	if readJSON(filepath.Join(dir, "devices.json"), &list) == nil {
		for _, d := range list {
			if d != nil && d.Key != "" {
				s.devices[d.Key] = d
			}
		}
	}
	readJSON(filepath.Join(dir, "history.json"), &s.history)
	readJSON(filepath.Join(dir, "settings.json"), &s.settings)
	if s.settings.KeepScans <= 0 {
		s.settings.KeepScans = 40
	}
	return s, nil
}

// Dir is the directory the data is in.
func (s *Store) Dir() string { return s.dir }

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// writeJSON replaces a file in one step, so a crash leaves the old one.
func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// KeyOf is the key a host is remembered by.
func KeyOf(h *engine.Host) string {
	if h.MAC != "" {
		return strings.ToLower(h.MAC)
	}
	return "ip:" + h.IP
}

// Annotate sets a host's key and tells whether the app saw it before.
func (s *Store) Annotate(h *engine.Host) {
	h.Key = KeyOf(h)
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.devices[h.Key]; d != nil {
		h.IsNew, h.FirstSeen = false, d.FirstSeen
	} else {
		h.IsNew, h.FirstSeen = !h.IsSelf, ""
	}
}

// Settings returns the user's settings.
func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// SaveSettings replaces the user's settings.
func (s *Store) SaveSettings(v Settings) error {
	if v.KeepScans <= 0 {
		v.KeepScans = 40
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings = v
	return writeJSON(filepath.Join(s.dir, "settings.json"), v)
}

// Devices lists the devices seen, most recently seen first.
func (s *Store) Devices() []Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Device, 0, len(s.devices))
	for _, d := range s.devices {
		out = append(out, *d)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].LastSeen != out[b].LastSeen {
			return out[a].LastSeen > out[b].LastSeen
		}
		return out[a].Key < out[b].Key
	})
	return out
}

func (s *Store) saveDevices() error {
	list := make([]*Device, 0, len(s.devices))
	for _, d := range s.devices {
		list = append(list, d)
	}
	sort.Slice(list, func(a, b int) bool { return list[a].Key < list[b].Key })
	return writeJSON(filepath.Join(s.dir, "devices.json"), list)
}

// UpdateDevice changes what the user says about a device.
func (s *Store) UpdateDevice(key string, p DevicePatch) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[key]
	if d == nil {
		return Device{}, errors.New("that device is not in the inventory yet: it is added when its scan ends")
	}
	d.CustomName, d.CustomType = strings.TrimSpace(p.CustomName), p.CustomType
	d.Notes, d.Favorite, d.Trusted = p.Notes, p.Favorite, p.Trusted
	return *d, s.saveDevices()
}

// ForgetDevice removes a device from the inventory.
func (s *Store) ForgetDevice(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.devices, key)
	return s.saveDevices()
}

// RecordScan saves a scan and updates the inventory with its hosts. It
// returns how many devices were not seen before.
func (s *Store) RecordScan(sum *engine.ScanSummary, hosts []engine.Host) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	for i := range hosts {
		h := &hosts[i]
		h.Key = KeyOf(h)
		d := s.devices[h.Key]
		if d == nil {
			d = &Device{Key: h.Key, FirstSeen: now, Trusted: h.IsSelf || h.IsGateway}
			s.devices[h.Key] = d
			if !h.IsSelf {
				h.IsNew = true
				sum.NewDevices++
			}
		} else {
			h.IsNew = false
		}
		h.FirstSeen = d.FirstSeen
		d.MAC, d.IP, d.LastSeen = h.MAC, h.IP, now
		d.Seen++
		if h.Hostname != "" {
			d.Hostname = h.Hostname
		}
		if h.Vendor != "" {
			d.Vendor = h.Vendor
		}
		if h.DeviceType != "" && h.DeviceType != "unknown" {
			d.DeviceType = h.DeviceType
		}
		if h.OS.Family != "" && h.OS.Family != "unknown" {
			d.OSName, d.OSFamily = h.OS.Name, h.OS.Family
		}
	}
	if err := s.saveDevices(); err != nil {
		return err
	}
	if err := writeJSON(s.scanPath(sum.ID), ScanDetail{Summary: *sum, Hosts: hosts}); err != nil {
		return err
	}
	s.history = append([]engine.ScanSummary{*sum}, s.history...)
	for len(s.history) > s.settings.KeepScans {
		last := s.history[len(s.history)-1]
		os.Remove(s.scanPath(last.ID))
		s.history = s.history[:len(s.history)-1]
	}
	return writeJSON(filepath.Join(s.dir, "history.json"), s.history)
}

func (s *Store) scanPath(id string) string {
	// IDs are timestamps the app made; keep anything else out of the path.
	clean := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return -1
	}, id)
	return filepath.Join(s.dir, "scans", clean+".json")
}

// History lists the saved scans, newest first.
func (s *Store) History() []engine.ScanSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]engine.ScanSummary{}, s.history...)
}

// LoadScan reads a saved scan.
func (s *Store) LoadScan(id string) (ScanDetail, error) {
	var d ScanDetail
	if err := readJSON(s.scanPath(id), &d); err != nil {
		return d, errors.New("that scan is no longer saved")
	}
	return d, nil
}

// DeleteScan removes a saved scan.
func (s *Store) DeleteScan(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	os.Remove(s.scanPath(id))
	kept := s.history[:0]
	for _, h := range s.history {
		if h.ID != id {
			kept = append(kept, h)
		}
	}
	s.history = kept
	return writeJSON(filepath.Join(s.dir, "history.json"), s.history)
}

// ClearHistory removes every saved scan.
func (s *Store) ClearHistory() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.history {
		os.Remove(s.scanPath(h.ID))
	}
	s.history = nil
	return writeJSON(filepath.Join(s.dir, "history.json"), []engine.ScanSummary{})
}

// ClearDevices empties the inventory.
func (s *Store) ClearDevices() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices = map[string]*Device{}
	return s.saveDevices()
}

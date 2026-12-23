package engine

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strings"
	"sync"
)

// The IEEE MA-L registry: "AABBCC\tOrganization" lines, gzipped. Regenerate
// it with tools/genoui.
//
//go:embed data/oui.tsv.gz
var ouiGz []byte

var (
	ouiOnce sync.Once
	ouiMap  map[string]string
)

func loadOUI() {
	ouiMap = make(map[string]string, 42000)
	zr, err := gzip.NewReader(bytes.NewReader(ouiGz))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		if prefix, name, ok := strings.Cut(sc.Text(), "\t"); ok {
			ouiMap[prefix] = name
		}
	}
}

// macHex returns the 12 hex digits of a MAC address in upper case, or "".
func macHex(mac string) string {
	var b strings.Builder
	for _, r := range mac {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'F':
			b.WriteRune(r)
		case r >= 'a' && r <= 'f':
			b.WriteRune(r - 32)
		}
	}
	if b.Len() != 12 {
		return ""
	}
	return b.String()
}

// VendorOf returns the organization a MAC address's prefix is registered
// to, or "" when it is unknown or the address is a private one.
func VendorOf(mac string) string {
	h := macHex(mac)
	if h == "" || IsRandomMAC(mac) {
		return ""
	}
	ouiOnce.Do(loadOUI)
	return ouiMap[h[:6]]
}

// IsRandomMAC reports whether a MAC address is locally administered, as the
// private addresses phones and laptops make up for each network are.
func IsRandomMAC(mac string) bool {
	h := macHex(mac)
	if h == "" {
		return false
	}
	switch h[1] {
	case '2', '6', 'A', 'E':
		return true
	}
	return false
}

// FormatMAC writes a hardware address as aa:bb:cc:dd:ee:ff.
func FormatMAC(b []byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, len(b)*3)
	for i, c := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, hex[c>>4], hex[c&15])
	}
	return string(out)
}

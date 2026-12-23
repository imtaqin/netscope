// Command genoui converts the IEEE OUI registry (oui.csv, from
// https://standards-oui.ieee.org/oui/oui.csv) into the compact, gzipped
// table that package engine embeds.
//
//	go run ./tools/genoui path/to/oui.csv internal/engine/data/oui.tsv.gz
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: genoui <oui.csv> <out.tsv.gz>")
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rows, err := r.ReadAll()
	if err != nil {
		log.Fatal(err)
	}
	seen := map[string]string{}
	for _, row := range rows[1:] {
		if len(row) < 3 || len(row[1]) != 6 {
			continue
		}
		name := strings.Join(strings.Fields(row[2]), " ")
		if name == "" {
			continue
		}
		seen[strings.ToUpper(row[1])] = name
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	for _, k := range keys {
		fmt.Fprintf(zw, "%s\t%s\n", k, seen[k])
	}
	if err := zw.Close(); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(os.Args[2], buf.Bytes(), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d prefixes, %d bytes\n", len(keys), buf.Len())
}

package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func isStructuredOutput(format string) bool {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json", "yaml", "toml":
		return true
	default:
		return false
	}
}

func writeStructured(w io.Writer, format string, data any) error {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" || f == "table" {
		f = model.CfgTypeYaml
	}
	bs, err := model.Output(&data, f)
	if err != nil {
		return err
	}
	_, err = w.Write(bs)
	if err == nil && (len(bs) == 0 || bs[len(bs)-1] != '\n') {
		_, err = w.Write([]byte("\n"))
	}
	return err
}

func newTableWriter(w io.Writer) table.Writer {
	if w == nil {
		w = os.Stdout
	}
	tw := table.NewWriter()
	tw.SetOutputMirror(w)
	tw.SetStyle(table.StyleLight)
	return tw
}

func formatBytes(b uint64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.2fGiB", float64(b)/gb)
	case b >= mb:
		return fmt.Sprintf("%.2fMiB", float64(b)/mb)
	case b >= kb:
		return fmt.Sprintf("%.1fKiB", float64(b)/kb)
	default:
		return fmt.Sprintf("%dB", b)
	}
}

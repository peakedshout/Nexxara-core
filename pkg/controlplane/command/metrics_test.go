package command

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestParseProcStatmRSSBytes(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		pageSize int64
		want     int64
		wantOK   bool
	}{
		{name: "valid-4k", input: "30000 7770 4000 100 0 12000 0\n", pageSize: 4096, want: 7770 * 4096, wantOK: true},
		{name: "valid-64k", input: "1000 250 100 10 0 200 0", pageSize: 65536, want: 250 * 65536, wantOK: true},
		{name: "zero-rss", input: "1000 0 0 0 0 0 0", pageSize: 4096, want: 0, wantOK: false},
		{name: "negative-rss", input: "1000 -5 0", pageSize: 4096, want: 0, wantOK: false},
		{name: "malformed", input: "only-one-field", pageSize: 4096, want: 0, wantOK: false},
		{name: "bad-pagesize", input: "1000 100 0", pageSize: 0, want: 0, wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseProcStatmRSSBytes(tc.input, tc.pageSize)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("parseProcStatmRSSBytes(%q, %d) = (%d, %v), want (%d, %v)", tc.input, tc.pageSize, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestRenderPrometheusMetrics_IncludesProcessResourceMetrics(t *testing.T) {
	c := &Cmd{}
	text := c.renderPrometheusMetrics()

	parseMetric := func(name string) (string, bool) {
		prefix := name + " "
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, prefix) {
				return strings.TrimSpace(strings.TrimPrefix(line, prefix)), true
			}
		}
		return "", false
	}

	// go_cpu_cores is always available on every platform.
	cpuCoresStr, ok := parseMetric("go_cpu_cores")
	if !ok {
		t.Fatalf("expected go_cpu_cores in /metrics output:\n%s", text)
	}
	cpuCores, err := strconv.Atoi(cpuCoresStr)
	if err != nil || cpuCores != runtime.NumCPU() {
		t.Fatalf("go_cpu_cores = %q, want %d", cpuCoresStr, runtime.NumCPU())
	}

	if runtime.GOOS == "linux" {
		for _, wantHeader := range []string{
			"# TYPE process_resident_memory_bytes gauge",
			"# TYPE process_cpu_seconds_total counter",
			"# TYPE process_max_fds gauge",
			"# TYPE go_cpu_cores gauge",
		} {
			if !strings.Contains(text, wantHeader) {
				t.Fatalf("missing expected Prometheus header %q in:\n%s", wantHeader, text)
			}
		}

		rssStr, ok := parseMetric("process_resident_memory_bytes")
		if !ok {
			t.Fatalf("missing process_resident_memory_bytes on linux:\n%s", text)
		}
		rss, err := strconv.ParseInt(rssStr, 10, 64)
		if err != nil || rss <= 0 {
			t.Fatalf("invalid process_resident_memory_bytes = %q", rssStr)
		}

		cpuStr, ok := parseMetric("process_cpu_seconds_total")
		if !ok {
			t.Fatalf("missing process_cpu_seconds_total on linux:\n%s", text)
		}
		cpuSec, err := strconv.ParseFloat(cpuStr, 64)
		if err != nil || cpuSec < 0 {
			t.Fatalf("invalid process_cpu_seconds_total = %q", cpuStr)
		}

		maxFDsStr, ok := parseMetric("process_max_fds")
		if !ok {
			t.Fatalf("missing process_max_fds on linux:\n%s", text)
		}
		maxFDs, err := strconv.ParseInt(maxFDsStr, 10, 64)
		if err != nil || maxFDs <= 0 {
			t.Fatalf("invalid process_max_fds = %q", maxFDsStr)
		}
		if openFDsStr, hasOpen := parseMetric("process_open_fds"); hasOpen {
			if openFDs, oErr := strconv.ParseInt(openFDsStr, 10, 64); oErr == nil && maxFDs < openFDs {
				t.Fatalf("expected process_max_fds (%d) >= process_open_fds (%d)", maxFDs, openFDs)
			}
		}
	}
}

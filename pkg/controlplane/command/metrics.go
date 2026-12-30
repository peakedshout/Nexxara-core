package command

import (
	"fmt"
	"net/http"
	"os"
	"runtime"
	"runtime/metrics"
	"sort"
	"strconv"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
)

// processMetricsSample captures on-demand OS process resource counters for the
// current manager process (in linkMode: 0 this covers the entire in-process node;
// in linkMode: 1 it reflects the manager process itself, excluding __servant subprocesses).
type processMetricsSample struct {
	rssBytes   int64
	hasRSS     bool
	cpuSeconds float64
	hasCPU     bool
	maxFDs     uint64
	hasMaxFDs  bool
}

// parseProcStatmRSSBytes parses the second column (resident set pages) of Linux /proc/self/statm.
func parseProcStatmRSSBytes(content string, pageSize int64) (int64, bool) {
	if pageSize <= 0 {
		return 0, false
	}
	fields := strings.Fields(content)
	if len(fields) < 2 {
		return 0, false
	}
	pages, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || pages <= 0 {
		return 0, false
	}
	return pages * pageSize, true
}

func countProcessOpenFDs() int {
	for _, dir := range []string{"/proc/self/fd", "/dev/fd"} {
		if entries, err := os.ReadDir(dir); err == nil {
			return len(entries)
		}
	}
	return -1
}

func readMemMetricsNoSTW() (allocBytes, heapInuseBytes, sysBytes uint64) {
	samples := [3]metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/total:bytes"},
	}
	metrics.Read(samples[:])
	if samples[0].Value.Kind() == metrics.KindUint64 {
		allocBytes = samples[0].Value.Uint64()
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		heapInuseBytes = allocBytes + samples[1].Value.Uint64()
	} else {
		heapInuseBytes = allocBytes
	}
	if samples[2].Value.Kind() == metrics.KindUint64 {
		sysBytes = samples[2].Value.Uint64()
	}
	return allocBytes, heapInuseBytes, sysBytes
}

// renderPrometheusMetrics formats live Manager, Go runtime resource, Xray traffic,
// and extension metrics in standard Prometheus text exposition format (0.0.4).
func (c *Cmd) renderPrometheusMetrics() string {
	var b strings.Builder
	allocBytes, heapInuseBytes, sysBytes := readMemMetricsNoSTW()
	b.WriteString("# HELP go_goroutines Number of goroutines that currently exist.\n")
	b.WriteString("# TYPE go_goroutines gauge\n")
	fmt.Fprintf(&b, "go_goroutines %d\n", runtime.NumGoroutine())
	b.WriteString("# HELP go_memstats_alloc_bytes Number of bytes allocated and still in use.\n")
	b.WriteString("# TYPE go_memstats_alloc_bytes gauge\n")
	fmt.Fprintf(&b, "go_memstats_alloc_bytes %d\n", allocBytes)
	b.WriteString("# HELP go_memstats_heap_inuse_bytes Number of heap bytes that are in use.\n")
	b.WriteString("# TYPE go_memstats_heap_inuse_bytes gauge\n")
	fmt.Fprintf(&b, "go_memstats_heap_inuse_bytes %d\n", heapInuseBytes)
	b.WriteString("# HELP go_memstats_sys_bytes Number of bytes obtained from system.\n")
	b.WriteString("# TYPE go_memstats_sys_bytes gauge\n")
	fmt.Fprintf(&b, "go_memstats_sys_bytes %d\n", sysBytes)
	if fds := countProcessOpenFDs(); fds >= 0 {
		b.WriteString("# HELP process_open_fds Number of open file descriptors.\n")
		b.WriteString("# TYPE process_open_fds gauge\n")
		fmt.Fprintf(&b, "process_open_fds %d\n", fds)
	}
	proc := collectProcessMetrics()
	if proc.hasRSS && proc.rssBytes > 0 {
		b.WriteString("# HELP process_resident_memory_bytes Resident memory size in bytes.\n")
		b.WriteString("# TYPE process_resident_memory_bytes gauge\n")
		fmt.Fprintf(&b, "process_resident_memory_bytes %d\n", proc.rssBytes)
	}
	if proc.hasCPU && proc.cpuSeconds >= 0 {
		b.WriteString("# HELP process_cpu_seconds_total Total user and system CPU time spent in seconds.\n")
		b.WriteString("# TYPE process_cpu_seconds_total counter\n")
		fmt.Fprintf(&b, "process_cpu_seconds_total %.6f\n", proc.cpuSeconds)
	}
	if proc.hasMaxFDs && proc.maxFDs > 0 {
		b.WriteString("# HELP process_max_fds Maximum number of open file descriptors.\n")
		b.WriteString("# TYPE process_max_fds gauge\n")
		fmt.Fprintf(&b, "process_max_fds %d\n", proc.maxFDs)
	}
	if cpus := runtime.NumCPU(); cpus > 0 {
		b.WriteString("# HELP go_cpu_cores Number of logical CPUs usable by the current process.\n")
		b.WriteString("# TYPE go_cpu_cores gauge\n")
		fmt.Fprintf(&b, "go_cpu_cores %d\n", cpus)
	}
	if c._sdk == nil {
		return b.String()
	}
	if view, err := c._sdk.ManageView(); err == nil && view != nil {
		b.WriteString("# HELP nexxara_manager_links Number of managed instances by lifecycle state.\n")
		b.WriteString("# TYPE nexxara_manager_links gauge\n")
		states := make([]string, 0, len(view.LinkCount))
		for k := range view.LinkCount {
			if k != "" {
				states = append(states, k)
			}
		}
		sort.Strings(states)
		for _, st := range states {
			fmt.Fprintf(&b, "nexxara_manager_links{state=%q} %d\n", st, view.LinkCount[st])
		}

		if len(view.EngineCount) > 0 {
			b.WriteString("# HELP nexxara_manager_engines Number of managed instances by engine.\n")
			b.WriteString("# TYPE nexxara_manager_engines gauge\n")
			engines := make([]string, 0, len(view.EngineCount))
			for k := range view.EngineCount {
				engines = append(engines, k)
			}
			sort.Strings(engines)
			for _, eng := range engines {
				fmt.Fprintf(&b, "nexxara_manager_engines{engine=%q} %d\n", eng, view.EngineCount[eng])
			}
		}

		if view.InMonitor != nil {
			b.WriteString("# HELP nexxara_manager_inbound_rx_bytes_total Total inbound bytes received.\n")
			b.WriteString("# TYPE nexxara_manager_inbound_rx_bytes_total counter\n")
			fmt.Fprintf(&b, "nexxara_manager_inbound_rx_bytes_total %d\n", view.InMonitor.RCount)
			b.WriteString("# HELP nexxara_manager_inbound_tx_bytes_total Total inbound bytes transmitted.\n")
			b.WriteString("# TYPE nexxara_manager_inbound_tx_bytes_total counter\n")
			fmt.Fprintf(&b, "nexxara_manager_inbound_tx_bytes_total %d\n", view.InMonitor.WCount)
		}
		if view.OutMonitor != nil {
			b.WriteString("# HELP nexxara_manager_outbound_rx_bytes_total Total outbound bytes received.\n")
			b.WriteString("# TYPE nexxara_manager_outbound_rx_bytes_total counter\n")
			fmt.Fprintf(&b, "nexxara_manager_outbound_rx_bytes_total %d\n", view.OutMonitor.RCount)
			b.WriteString("# HELP nexxara_manager_outbound_tx_bytes_total Total outbound bytes transmitted.\n")
			b.WriteString("# TYPE nexxara_manager_outbound_tx_bytes_total counter\n")
			fmt.Fprintf(&b, "nexxara_manager_outbound_tx_bytes_total %d\n", view.OutMonitor.WCount)
		}
	}

	if extMetrics := kernel.DefaultRegistry().RenderExtensionMetrics(c.hostContext()); extMetrics != "" {
		b.WriteString(extMetrics)
	}
	return b.String()
}

func (c *Cmd) handlePrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	applySecurityHeaders(w)
	if c.isClosing() {
		writeAPIError(w, http.StatusServiceUnavailable, "NODE_STOPPING", "node is shutting down", nil)
		return
	}
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected GET", nil)
		return
	}
	metricsPublic := c._sdk != nil && c._sdk.Config() != nil && c._sdk.Config().API != nil && c._sdk.Config().API.MetricsPublic
	if !metricsPublic {
		if _, ok := c.authorizeAPIv1(w, r, "/metrics"); !ok {
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(c.renderPrometheusMetrics()))
}

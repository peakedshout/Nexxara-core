//go:build linux

package command

import (
	"math"
	"os"

	"golang.org/x/sys/unix"
)

func collectProcessMetrics() processMetricsSample {
	var out processMetricsSample

	if bs, err := os.ReadFile("/proc/self/statm"); err == nil {
		if rss, ok := parseProcStatmRSSBytes(string(bs), int64(os.Getpagesize())); ok {
			out.rssBytes = rss
			out.hasRSS = true
		}
	}

	var ru unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &ru); err == nil {
		cpu := float64(ru.Utime.Sec) + float64(ru.Stime.Sec) +
			(float64(ru.Utime.Usec)+float64(ru.Stime.Usec))/1e6
		if cpu >= 0 {
			out.cpuSeconds = cpu
			out.hasCPU = true
		}
	}

	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err == nil {
		if rl.Cur != unix.RLIM_INFINITY && rl.Cur > 0 && rl.Cur <= math.MaxInt64 {
			out.maxFDs = rl.Cur
			out.hasMaxFDs = true
		}
	}

	return out
}

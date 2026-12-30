//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !windows

package command

func collectProcessMetrics() processMetricsSample {
	return processMetricsSample{}
}

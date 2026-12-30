//go:build windows

package command

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modPsapi                = windows.NewLazySystemDLL("psapi.dll")
	procGetProcessMemoryInf = modPsapi.NewProc("GetProcessMemoryInfo")
)

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

func collectProcessMetrics() processMetricsSample {
	var out processMetricsSample
	h := windows.CurrentProcess()

	var pmc processMemoryCounters
	pmc.CB = uint32(unsafe.Sizeof(pmc))
	if r1, _, _ := procGetProcessMemoryInf.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&pmc)),
		uintptr(pmc.CB),
	); r1 != 0 && pmc.WorkingSetSize > 0 {
		out.rssBytes = int64(pmc.WorkingSetSize)
		out.hasRSS = true
	}

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err == nil {
		// Windows FILETIME ticks are 100-nanosecond intervals (1e7 per second).
		kTicks := uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)
		uTicks := uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime)
		out.cpuSeconds = float64(kTicks+uTicks) / 1e7
		out.hasCPU = true
	}

	return out
}

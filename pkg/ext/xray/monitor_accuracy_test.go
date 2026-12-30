package xray

import (
	"testing"
	"time"

	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

// TestXrayEngine_MonitorDoesNotCorruptSpeed ensures calling Monitor() repeatedly (e.g. from
// manager syncInfo or API polling) never invokes RecordSpeed() and therefore cannot zero out
// or spike the 1s speedometer snapshot computed by sampleSpeed().
func TestXrayEngine_MonitorDoesNotCorruptSpeed(t *testing.T) {
	inMon, err := netutil.NewMonitor()
	if err != nil {
		t.Fatal(err)
	}
	outMon, err := netutil.NewMonitor()
	if err != nil {
		t.Fatal(err)
	}
	eng := &xrayEngine{
		inMonitor:  inMon,
		outMonitor: outMon,
	}

	time.Sleep(100 * time.Millisecond)
	eng.inMonitor.AddCount(uint64(256<<10), uint64(512<<10))
	eng.outMonitor.AddCount(uint64(512<<10), uint64(256<<10))
	eng.sampleSpeed()

	inBefore, outBefore := eng.Monitor()
	if inBefore.RSpeed <= 0 || inBefore.WSpeed <= 0 || outBefore.RSpeed <= 0 || outBefore.WSpeed <= 0 {
		t.Fatalf("expected non-zero sampled speeds, got in=%+v out=%+v", inBefore, outBefore)
	}

	// Polling Monitor() 10 times in a tight loop must leave sampled speeds completely intact.
	for range 10 {
		inAfter, outAfter := eng.Monitor()
		if inAfter.RSpeed != inBefore.RSpeed || inAfter.WSpeed != inBefore.WSpeed ||
			outAfter.RSpeed != outBefore.RSpeed || outAfter.WSpeed != outBefore.WSpeed {
			t.Fatalf("Monitor() polling mutated speed: before=(%.2f,%.2f)/(%.2f,%.2f) after=(%.2f,%.2f)/(%.2f,%.2f)",
				inBefore.RSpeed, inBefore.WSpeed, outBefore.RSpeed, outBefore.WSpeed,
				inAfter.RSpeed, inAfter.WSpeed, outAfter.RSpeed, outAfter.WSpeed)
		}
	}
}

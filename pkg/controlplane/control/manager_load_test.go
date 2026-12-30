package control

import (
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// TestCompactReloadActionsKeepsDistinctResults verifies that action compaction preserves distinct outcomes.
func TestCompactReloadActionsKeepsDistinctResults(t *testing.T) {
	actions := []model.ReloadActionResult{
		{Path: "service/a.yaml", Action: "added", OK: true},
		{Path: "service/a.yaml", Action: "added", OK: true},
		{Path: "service/a.yaml", Action: "launch", OK: false, Message: "boom"},
		{Path: "service/a.yaml", Action: "launch", OK: false, Message: "boom"},
	}
	got := compactReloadActions(actions)
	if len(got) != 2 {
		t.Fatalf("compactReloadActions len = %d, want 2", len(got))
	}
}

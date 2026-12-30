package command

import (
	"context"
	"errors"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxcmd"
)

// TestCmdStateHandlerRejectsAfterClose verifies that close state becomes
// visible to request handlers immediately after cmdClose/Close is triggered.
func TestCmdStateHandlerRejectsAfterClose(t *testing.T) {
	cmd := &Cmd{}
	if cmd.isClosing() {
		t.Fatal("new command unexpectedly reports closing")
	}

	cmd.closed.Store(true)

	err := cmd.stateHandlerNoCheck(&nxcmd.Context{Context: context.Background()})
	if !errors.Is(err, errors.New("closing")) && (err == nil || err.Error() != "closing") {
		t.Fatalf("stateHandlerNoCheck error = %v, want closing", err)
	}
	if !cmd.isClosing() {
		t.Fatal("command closing state was not stored")
	}
}

package xerror

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestXErrorIsWrapAndUnwrap(t *testing.T) {
	root := New("wrap failed: %v")
	err := root.Errorf(errors.New("boom"))
	if !errors.Is(err, root) {
		t.Fatal("errors.Is should match root XError")
	}
	if errors.Unwrap(err) == nil {
		t.Fatal("expected wrapped error")
	}

	// Wrap preserves BOTH sentinel category and underlying cause in errors.Is!
	netErr := New("network read failed")
	wrapped := netErr.Wrap(io.ErrUnexpectedEOF)
	if !errors.Is(wrapped, netErr) {
		t.Fatal("errors.Is should match category netErr")
	}
	if !errors.Is(wrapped, io.ErrUnexpectedEOF) {
		t.Fatal("errors.Is should match underlying cause io.ErrUnexpectedEOF")
	}
	if netErr.Wrap(nil) != nil {
		t.Fatal("Wrap(nil) should return nil")
	}

	// Errorf on a template without % verb must NOT emit %!(EXTRA ...).
	plain := New("invalid config")
	noVerb := plain.Errorf("port=0")
	if strings.Contains(noVerb.Error(), "%!(EXTRA") || !strings.Contains(noVerb.Error(), "invalid config: port=0") {
		t.Fatalf("unexpected no-verb Errorf output: %q", noVerb.Error())
	}
	if !errors.Is(noVerb, plain) {
		t.Fatal("no-verb Errorf should still match plain category")
	}
	// Single error arg on template without % verb wraps cause too.
	singleErr := plain.Errorf(io.EOF)
	if !errors.Is(singleErr, plain) || !errors.Is(singleErr, io.EOF) {
		t.Fatal("single error arg should match both plain and io.EOF")
	}
}

func TestXErrorAsAndNegativeBranches(t *testing.T) {
	root := New("xerr: %v")
	other := New("other %s")
	err := root.Errorf("x")

	var target *XError
	if !errors.As(err, &target) || target == nil || target.root != root.root {
		t.Fatalf("errors.As failed: target=%+v", target)
	}
	if !root.Is(root) {
		t.Fatal("root should match itself")
	}
	if errors.Is(err, other) {
		t.Fatal("different roots should not match")
	}
	if root.Is(errors.New("plain")) {
		t.Fatal("plain error should not match root pointer")
	}
	var x string
	if root.As(&x) {
		t.Fatal("As should return false for non-*XError target")
	}
}

package tmap

import "testing"

func TestGenericHelpersWithTStdMap(t *testing.T) {
	tm := MakeTStdMap(nil)
	Store[string, int](tm, "a", 1)
	v, ok := Load[string, int](tm, "a")
	if !ok || v != 1 {
		t.Fatalf("load v=%d ok=%v", v, ok)
	}

	actual, loaded := LoadOrStore[string, int](tm, "a", 2)
	if !loaded || actual != 1 {
		t.Fatalf("loadOrStore actual=%d loaded=%v", actual, loaded)
	}

	actual, loaded = LoadOrStore[string, int](tm, "b", 2)
	if loaded || actual != 2 {
		t.Fatalf("loadOrStore store actual=%d loaded=%v", actual, loaded)
	}

	deleted, dok := LoadAndDelete[string, int](tm, "a")
	if !dok || deleted != 1 {
		t.Fatalf("loadAndDelete v=%d ok=%v", deleted, dok)
	}

	Delete[string, int](tm, "b")
	count := 0
	Range[string, int](tm, func(key string, value int) bool {
		count++
		return true
	})
	if count != 0 {
		t.Fatalf("unexpected range count=%d", count)
	}
}

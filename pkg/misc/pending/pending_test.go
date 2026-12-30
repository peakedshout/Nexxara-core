package pending

import (
	"errors"
	"testing"
)

func TestRegistryAddLoadDelete(t *testing.T) {
	r := NewRegistry[int]()
	if err := r.Add("a", 1); err != nil {
		t.Fatal(err)
	}
	v, ok := r.LoadAndDelete("a")
	if !ok || v != 1 {
		t.Fatal("unexpected load/delete result")
	}
	_, ok = r.LoadAndDelete("a")
	if ok {
		t.Fatal("expected deleted key")
	}
}

func TestRegistryConflict(t *testing.T) {
	r := NewRegistry[int]()
	if err := r.Add("dup", 1); err != nil {
		t.Fatal(err)
	}
	err := r.Add("dup", 2)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("unexpected err: %v", err)
	}
}

func TestRegistryInvalidID(t *testing.T) {
	r := NewRegistry[int]()
	if err := r.Add(nil, 1); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("unexpected err: %v", err)
	}
	if err := r.Add([]int{1}, 1); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("unexpected err: %v", err)
	}
}

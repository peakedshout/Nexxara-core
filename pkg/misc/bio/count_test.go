package bio

import "testing"

func TestCounterAndIOCounter(t *testing.T) {
	c := NewCounter(0)
	c.Add(uint8(1))
	if err := c.AddWithError(uint64(10)); err != nil {
		t.Fatal(err)
	}
	if err := c.AddWithError(int32(5)); err != nil {
		t.Fatal(err)
	}
	if got := c.Get(); got != 16 {
		t.Fatalf("counter get=%d", got)
	}
	if err := c.SetWithError(uint16(3)); err != nil {
		t.Fatal(err)
	}
	if got := c.Get(); got != 3 {
		t.Fatalf("counter set=%d", got)
	}
	c.Set(uint8(4))
	if got := c.Get(); got != 4 {
		t.Fatalf("counter set direct=%d", got)
	}
	if c.GetView() == "" {
		t.Fatal("counter get view empty")
	}
	if err := c.AddWithError("bad"); err == nil {
		t.Fatal("expected invalid type error")
	}
	if err := c.SetWithError("bad"); err == nil {
		t.Fatal("expected invalid type error")
	}

	ioc := NewIOCounter(1, 2)
	ioc.Add(uint8(1), uint8(2))
	if err := ioc.AddWithError(uint8(3), int8(4)); err != nil {
		t.Fatal(err)
	}
	r, w := ioc.Get()
	if r != 5 || w != 8 {
		t.Fatalf("io counter get r=%d w=%d", r, w)
	}
	if err := ioc.SetWithError(uint32(9), uint32(11)); err != nil {
		t.Fatal(err)
	}
	ioc.Set(uint16(10), uint16(12))
	r, w = ioc.Get()
	if r != 10 || w != 12 {
		t.Fatalf("io counter set r=%d w=%d", r, w)
	}
	rv, wv := ioc.GetView()
	if rv == "" || wv == "" {
		t.Fatal("iocounter get view empty")
	}
	if err := ioc.AddWithError(nil, uint8(1)); err == nil {
		t.Fatal("expected add error")
	}
	if err := ioc.SetWithError(uint8(1), nil); err == nil {
		t.Fatal("expected set error")
	}

	if FormatCount(1024) == "" {
		t.Fatal("format count empty")
	}
	if FormatCount(1<<40) == "" {
		t.Fatal("format count large empty")
	}
	if got := FormatCount(1 << 50); got != "1.00PB" {
		t.Fatalf("expected 1.00PB, got %q", got)
	}
}

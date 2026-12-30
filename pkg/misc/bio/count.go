package bio

import (
	"errors"
	"strconv"
	"sync/atomic"
)

var ErrInvalidIntType = errors.New("invalid int type")

func NewIOCounter(r, w uint64) *IOCounter {
	return &IOCounter{
		r: NewCounter(r),
		w: NewCounter(w),
	}
}

type IOCounter struct {
	r *Counter
	w *Counter
}

func (c *IOCounter) Add(r, w any) {
	if err := c.AddWithError(r, w); err != nil {
		panic(err)
	}
}

func (c *IOCounter) AddWithError(r, w any) error {
	if err := c.r.AddWithError(r); err != nil {
		return err
	}
	if err := c.w.AddWithError(w); err != nil {
		return err
	}
	return nil
}

func (c *IOCounter) Get() (r, w uint64) {
	return c.r.Get(), c.w.Get()
}

func (c *IOCounter) GetView() (r, w string) {
	return c.r.GetView(), c.w.GetView()
}

func (c *IOCounter) Set(r, w any) {
	if err := c.SetWithError(r, w); err != nil {
		panic(err)
	}
}

func (c *IOCounter) SetWithError(r, w any) error {
	if err := c.r.SetWithError(r); err != nil {
		return err
	}
	if err := c.w.SetWithError(w); err != nil {
		return err
	}
	return nil
}

func NewCounter(i uint64) *Counter {
	return &Counter{i: i}
}

type Counter struct {
	i uint64
}

func (c *Counter) Add(a any) {
	if err := c.AddWithError(a); err != nil {
		panic(err)
	}
}

func (c *Counter) AddWithError(a any) error {
	switch i := a.(type) {
	case int:
		if i == 0 {
			return nil
		}
		atomic.AddUint64(&c.i, uint64(i))
	case uint:
		if i == 0 {
			return nil
		}
		atomic.AddUint64(&c.i, uint64(i))
	case int8:
		if i == 0 {
			return nil
		}
		atomic.AddUint64(&c.i, uint64(i))
	case uint8:
		if i == 0 {
			return nil
		}
		atomic.AddUint64(&c.i, uint64(i))
	case int16:
		if i == 0 {
			return nil
		}
		atomic.AddUint64(&c.i, uint64(i))
	case uint16:
		if i == 0 {
			return nil
		}
		atomic.AddUint64(&c.i, uint64(i))
	case int32:
		if i == 0 {
			return nil
		}
		atomic.AddUint64(&c.i, uint64(i))
	case uint32:
		if i == 0 {
			return nil
		}
		atomic.AddUint64(&c.i, uint64(i))
	case int64:
		if i == 0 {
			return nil
		}
		atomic.AddUint64(&c.i, uint64(i))
	case uint64:
		if i == 0 {
			return nil
		}
		atomic.AddUint64(&c.i, i)
	default:
		return ErrInvalidIntType
	}
	return nil
}

func (c *Counter) Get() uint64 {
	return atomic.LoadUint64(&c.i)
}

func (c *Counter) GetView() string {
	return formatCount(c.Get())
}

func (c *Counter) Set(a any) {
	if err := c.SetWithError(a); err != nil {
		panic(err)
	}
}

func (c *Counter) SetWithError(a any) error {
	switch i := a.(type) {
	case int:
		atomic.StoreUint64(&c.i, uint64(i))
	case uint:
		atomic.StoreUint64(&c.i, uint64(i))
	case int8:
		atomic.StoreUint64(&c.i, uint64(i))
	case uint8:
		atomic.StoreUint64(&c.i, uint64(i))
	case int16:
		atomic.StoreUint64(&c.i, uint64(i))
	case uint16:
		atomic.StoreUint64(&c.i, uint64(i))
	case int32:
		atomic.StoreUint64(&c.i, uint64(i))
	case uint32:
		atomic.StoreUint64(&c.i, uint64(i))
	case int64:
		atomic.StoreUint64(&c.i, uint64(i))
	case uint64:
		atomic.StoreUint64(&c.i, i)
	default:
		return ErrInvalidIntType
	}
	return nil
}

func formatCount(count uint64) string {
	var buf [32]byte
	var unit string
	var val float64
	f := float64(count)
	switch {
	case count < 1024:
		val, unit = f, "B"
	case count < 1024*1024:
		val, unit = f/(1024), "KB"
	case count < 1024*1024*1024:
		val, unit = f/(1024*1024), "MB"
	case count < 1024*1024*1024*1024:
		val, unit = f/(1024*1024*1024), "GB"
	case count < 1024*1024*1024*1024*1024:
		val, unit = f/(1024*1024*1024*1024), "TB"
	case count < 1024*1024*1024*1024*1024*1024:
		val, unit = f/(1024*1024*1024*1024*1024), "PB"
	default:
		val, unit = f/(1024*1024*1024*1024*1024*1024), "EB"
	}
	b := strconv.AppendFloat(buf[:0], val, 'f', 2, 64)
	b = append(b, unit...)
	return string(b)
}

func FormatCount(count uint64) string {
	return formatCount(count)
}

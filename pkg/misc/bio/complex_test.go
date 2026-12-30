package bio

import (
	"bytes"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

type testWriteCloser struct {
	buf bytes.Buffer
	ch  chan []byte
	fn  func([]byte) error

	closed atomic.Bool
}

func (t *testWriteCloser) Write(p []byte) (int, error) {
	if t.fn != nil {
		if err := t.fn(p); err != nil {
			return 0, err
		}
	}
	cp := append([]byte(nil), p...)
	t.buf.Write(cp)
	if t.ch != nil {
		select {
		case t.ch <- cp:
		default:
		}
	}
	return len(p), nil
}

func (t *testWriteCloser) Close() error {
	t.closed.Store(true)
	return nil
}

func TestBroadcastBasic(t *testing.T) {
	bc := NewBroadcast()
	defer bc.Close()
	w := &testWriteCloser{ch: make(chan []byte, 1)}
	id := bc.SetListener(w)
	if id == 0 {
		t.Fatal("listener id should be positive")
	}
	_, err := bc.Write([]byte("ok"))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-w.ch:
		if string(got) != "ok" {
			t.Fatalf("got=%q", string(got))
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting listener data")
	}
	bc.DelListener(id)
	bc.DelAndCloseListener(id)
}

func TestBroadcastCloseErrAndReader(t *testing.T) {
	r, w := io.Pipe()
	bc := NewBroadcastWithReader(r, 4)
	listener := &testWriteCloser{ch: make(chan []byte, 1)}
	id := bc.SetListener(listener)
	if _, err := w.Write([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-listener.ch:
		if string(got) != "ab" {
			t.Fatalf("got=%q", string(got))
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting reader broadcast")
	}
	_ = w.CloseWithError(errors.New("boom"))
	time.Sleep(20 * time.Millisecond)
	if bc.Err() == nil {
		t.Fatal("expected close err")
	}
	bc.DelAndCloseListener(id)
	if !listener.closed.Load() {
		t.Fatal("listener should be closed")
	}
	_, err := bc.Write([]byte("x"))
	if err == nil {
		t.Fatal("write after close should fail")
	}
}

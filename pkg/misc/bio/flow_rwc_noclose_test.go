package bio

import (
	"bytes"
	"io"
	"testing"
)

func TestFlowReadWriterWrapper(t *testing.T) {
	buf := new(bytes.Buffer)
	frw := NewFlowReadWriter(buf)

	var wc int
	wDone := frw.WriteCount(&wc)
	if _, err := frw.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	wDone()
	if wc != 3 {
		t.Fatalf("unexpected write count: %d", wc)
	}

	var rc int
	rDone := frw.ReadCount(&rc)
	b := make([]byte, 3)
	if _, err := frw.Read(b); err != nil {
		t.Fatal(err)
	}
	rDone()
	if string(b) != "abc" {
		t.Fatalf("unexpected read data: %q", string(b))
	}
	if rc != 3 {
		t.Fatalf("unexpected read count: %d", rc)
	}
}

type testCloser struct {
	closed bool
}

func (tc *testCloser) Close() error {
	tc.closed = true
	return nil
}

func TestRWCAndNoCloseBody(t *testing.T) {
	rwc := NewRWC(nil, nil, nil)
	if _, err := rwc.Read(make([]byte, 1)); err != ErrNilReader {
		t.Fatalf("unexpected read err: %v", err)
	}
	if _, err := rwc.Write([]byte("x")); err != ErrNilWriter {
		t.Fatalf("unexpected write err: %v", err)
	}
	if err := rwc.Close(); err != nil {
		t.Fatal(err)
	}

	tc := &testCloser{}
	rwc2 := NewRWC(bytes.NewBufferString("a"), &bytes.Buffer{}, tc)
	if err := rwc2.Close(); err != nil {
		t.Fatal(err)
	}
	if !tc.closed {
		t.Fatal("custom closer should be invoked")
	}

	body := NewNoCloseBody([]byte("xyz"))
	b, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "xyz" {
		t.Fatalf("unexpected body: %q", string(b))
	}
	if err = body.Close(); err != nil {
		t.Fatal(err)
	}
}

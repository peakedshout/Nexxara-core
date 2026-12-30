package bio

import (
	"errors"
	"io"
	"testing"
)

type testPacketReader struct {
	packets [][]byte
	errAt   int
	idx     int
}

func (tpr *testPacketReader) ReadPacket() ([]byte, error) {
	if tpr.errAt >= 0 && tpr.idx == tpr.errAt {
		return nil, io.EOF
	}
	if tpr.idx >= len(tpr.packets) {
		return nil, io.EOF
	}
	p := tpr.packets[tpr.idx]
	tpr.idx++
	return p, nil
}

func TestBufferReaderRead(t *testing.T) {
	r := &testPacketReader{packets: [][]byte{[]byte("ab"), []byte("cd")}, errAt: -1}
	br := NewBufferReaderWithOpt(r, 1, 8)
	b := make([]byte, 4)
	n, err := br.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || string(b[:n]) != "ab" {
		t.Fatalf("n=%d data=%q", n, string(b[:n]))
	}
	n, err = br.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || string(b[:n]) != "cd" {
		t.Fatalf("n=%d data=%q", n, string(b[:n]))
	}
}

func TestBufferReaderToBufferError(t *testing.T) {
	r := &testPacketReader{packets: nil, errAt: 0}
	br := NewBufferReader(r)
	b := make([]byte, 1)
	_, err := br.Read(b)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("unexpected err: %v", err)
	}
}

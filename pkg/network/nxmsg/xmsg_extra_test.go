package nxmsg

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestXMsgNilAndTypeBranches(t *testing.T) {
	var xm *XMsg
	if xm.Header() != "" || xm.Opt() != OptUnknown || xm.Id() != 0 || xm.Flag() != 0 {
		t.Fatal("nil nxmsg getters mismatch")
	}

	x, err := newXMsg("h", FlagOne, 1, OptMsg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !x.NilData() {
		t.Fatal("nil data flag should be true")
	}

	if err = x.Marshal([]byte("raw")); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err = x.Unmarshal(&raw); err != nil || string(raw) != "raw" {
		t.Fatalf("raw unmarshal failed: %v", err)
	}

	var buf bytes.Buffer
	if err = x.Unmarshal(&buf); err != nil || buf.String() != "raw" {
		t.Fatalf("writer unmarshal failed: %v", err)
	}

	if err = x.Marshal("str"); err != nil {
		t.Fatal(err)
	}
	var out string
	if err = x.Unmarshal(&out); err != nil || out != "str" {
		t.Fatalf("string unmarshal failed: %v", err)
	}

	if err = x.Marshal(NoBytes([]byte(`{"a":1}`))); err != nil {
		t.Fatal(err)
	}
	var nb NoBytes
	if err = x.Unmarshal(&nb); err != nil || string(nb) != `{"a":1}` {
		t.Fatalf("nobytes unmarshal failed: %v", err)
	}

	if err = x.Marshal(errors.New("xerr")); err != nil {
		t.Fatal(err)
	}
	if err = x.Unmarshal(&out); err == nil {
		t.Fatal("expected error data branch")
	}

	x.data = []byte{0xFF, 1, 2}
	if err = x.Unmarshal(&out); err == nil {
		t.Fatal("expected unknown data type error")
	}

	x.data = nil
	if err = x.Unmarshal(&out); err == nil {
		t.Fatal("expected empty data error")
	}

	if err = x.Marshal(io.NopCloser(bytes.NewBufferString("abc"))); err != nil {
		t.Fatal(err)
	}
	if err = x.Unmarshal(&raw); err != nil || string(raw) != "abc" {
		t.Fatalf("reader marshal branch failed: %v", err)
	}
}

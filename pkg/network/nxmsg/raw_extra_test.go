package nxmsg

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/protocol/jsonprotocol"
)

func TestRawLauncherAndReadWrite(t *testing.T) {
	cp := &jsonprotocol.JsonProtocol{}
	buf := new(bytes.Buffer)
	x1, err := newXMsg("h", FlagOne, 1, OptMsg, "abc")
	if err != nil {
		t.Fatal(err)
	}
	n, err := WriteCMsg(buf, cp, x1)
	if err != nil || n <= 0 {
		t.Fatalf("write n=%d err=%v", n, err)
	}
	x2, rn, err := ReadXMsg(buf, cp)
	if err != nil || rn <= 0 {
		t.Fatalf("read n=%d err=%v", rn, err)
	}
	var out string
	if err = x2.Unmarshal(&out); err != nil || out != "abc" {
		t.Fatalf("out=%q err=%v", out, err)
	}

	rw := new(bytes.Buffer)
	xl := NewXLauncher(rw, cp, FlagOne)
	if _, _, err = xl.SendXMsg("h2", 0, OptMsg, "v"); err != nil {
		t.Fatal(err)
	}
	xm, _, err := xl.ReadXMsg()
	if err != nil {
		t.Fatal(err)
	}
	if xm.Header() != "h2" {
		t.Fatal("header mismatch")
	}
}

func TestSessionGetterAndDelayTick(t *testing.T) {
	c1, c2 := io.Pipe()
	rwc := struct {
		io.Reader
		io.Writer
		io.Closer
	}{Reader: c1, Writer: c2, Closer: c1}
	s := NewSession(SessionConfig{RWC: rwc, Protocol: &jsonprotocol.JsonProtocol{}, Ctx: context.Background()})
	defer s.Close()

	_ = s.Id()
	_ = s.Context()
	_ = s.GetXMsgId()
	_ = s.GetDelay()
	_, _ = s.GetCount()
	_, _ = s.GetCountView()
	_, _ = s.Speed()
	_, _ = s.SpeedView()
	_ = s.LifeDuration()
	_ = s.CreateTime()
	_ = s.DeadTime()
	_ = s.MonitorInfo()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	ch := s.DelayTick(ctx, 10*time.Millisecond)
	<-ctx.Done()
	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
	}
}

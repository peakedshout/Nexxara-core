package nxmsg

import (
	"context"
	"fmt"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto/aesgcm"
	"github.com/peakedshout/Nexxara-core/pkg/misc/protocol/cfcprotocol"
	"net"
	"sync"
	"testing"
	"time"
)

func TestNewSession(t *testing.T) {
	key := []byte("00000000000000000000000000000000")
	pc, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
	if err != nil {
		t.Error(err)
	}
	cp := cfcprotocol.NewCFCProtocol(pc)

	ln, err := net.Listen("tcp", "")
	if err != nil {
		t.Error(err)
	}
	defer ln.Close()
	header := "header"
	data := "hello,world!"
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			t.Error(err)
		}
		defer conn.Close()
		s1 := NewSession(SessionConfig{
			RWC:      conn,
			Protocol: cp,
			Ctx:      context.Background(),
		})
		defer s1.Close()
		xMsg, _, err := s1.ReadXMsg()
		if err != nil {
			t.Error(err)
		}
		if xMsg.Header() != header || xMsg.Opt() != OptMsg {
			t.Error()
		}
		str := ""
		err = xMsg.Unmarshal(&str)
		if err != nil {
			t.Error(err)
		}
		if str != data {
			t.Error()
		}
		wg.Done()
	}()
	time.Sleep(1 * time.Second)
	conn, err := net.Dial(ln.Addr().Network(), ln.Addr().String())
	if err != nil {
		t.Error(err)
	}
	defer conn.Close()
	s2 := NewSession(SessionConfig{
		RWC:      conn,
		Protocol: cp,
		Ctx:      context.Background(),
	})
	defer s2.Close()
	_, _, err = s2.SendXMsg(header, 0, OptMsg, data)
	if err != nil {
		t.Error(err)
	}
	wg.Wait()
}

func TestNewSession2(t *testing.T) {
	key := []byte("00000000000000000000000000000000")
	pc, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
	if err != nil {
		t.Error(err)
	}
	cp := cfcprotocol.NewCFCProtocol(pc)

	ln, err := net.Listen("tcp", "")
	if err != nil {
		t.Error(err)
	}
	defer ln.Close()
	header := "header"
	data := "hello,world!"
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			t.Error(err)
		}
		defer conn.Close()
		s1 := NewSession(SessionConfig{
			RWC:      conn,
			Protocol: cp,
			Ctx:      context.Background(),
		})
		defer s1.Close()
		for i := 0; i < 10; i++ {
			xMsg, _, err := s1.ReadXMsg()
			if err != nil {
				t.Error(err)
			}
			if xMsg.Header() != header || xMsg.Opt() != OptMsg {
				t.Error()
			}
			str := ""
			err = xMsg.Unmarshal(&str)
			if err != nil {
				t.Error(err)
			}
			if str != data {
				t.Error()
			}
		}
		wg.Done()
	}()
	time.Sleep(1 * time.Second)
	conn, err := net.Dial(ln.Addr().Network(), ln.Addr().String())
	if err != nil {
		t.Error(err)
	}
	defer conn.Close()
	s2 := NewSession(SessionConfig{
		RWC:      conn,
		Protocol: cp,
		Ctx:      context.Background(),
	})
	defer s2.Close()
	for i := 0; i < 10; i++ {
		_, _, err = s2.SendXMsg(header, 0, OptMsg, data)
		if err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
}

func TestDelay(t *testing.T) {
	key := []byte("00000000000000000000000000000000")
	pc, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
	if err != nil {
		t.Error(err)
	}
	cp := cfcprotocol.NewCFCProtocol(pc)

	ln, err := net.Listen("tcp", "")
	if err != nil {
		t.Error(err)
	}
	defer ln.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			t.Error(err)
		}
		defer conn.Close()
		s1 := NewSession(SessionConfig{
			RWC:      conn,
			Protocol: cp,
			Ctx:      context.Background(),
		})
		defer s1.Close()
		go s1.ReadXMsg()
		wg.Wait()
	}()

	time.Sleep(1 * time.Second)
	conn, err := net.Dial(ln.Addr().Network(), ln.Addr().String())
	if err != nil {
		t.Error(err)
	}
	defer conn.Close()
	s2 := NewSession(SessionConfig{
		RWC:      conn,
		Protocol: cp,
		Ctx:      context.Background(),
	})
	defer s2.Close()
	go s2.ReadXMsg()
	time.Sleep(1 * time.Second)
	fmt.Println(s2.Delay(context.Background()))
	wg.Done()
}

// TestRawSession_NewSessionCanceledContextNoRace verifies that initializing NewSession
// with an already-canceled or concurrently-canceling context never races on rs.delay.
func TestRawSession_NewSessionCanceledContextNoRace(t *testing.T) {
	for range 200 {
		c1, c2 := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		go cancel()
		s := NewSession(SessionConfig{
			RWC: c1,
			Ctx: ctx,
		})
		_ = s.Close()
		_ = c2.Close()
	}
}

func TestNewSessionNilProtocolAndGetIdWraparound(t *testing.T) {
	// 1. Nil Protocol must fall back to default JsonProtocol without panicking on I/O.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	s1 := NewSession(SessionConfig{RWC: c1})
	s2 := NewSession(SessionConfig{RWC: c2})
	defer s1.Close()
	defer s2.Close()

	errCh := make(chan error, 1)
	go func() {
		_, _, err := s1.SendXMsg("nil-proto", 0, OptMsg, "ok")
		errCh <- err
	}()
	msg, _, err := s2.ReadXMsg()
	if err != nil {
		t.Fatalf("ReadXMsg with default nil protocol failed: %v", err)
	}
	defer msg.Release()
	if sendErr := <-errCh; sendErr != nil {
		t.Fatalf("SendXMsg with default nil protocol failed: %v", sendErr)
	}
	var got string
	if err := msg.Unmarshal(&got); err != nil || got != "ok" {
		t.Fatalf("unexpected unmarshaled payload: got=%q err=%v", got, err)
	}

	// 2. getId must wrap cleanly across 0x7fffffff and 0xffffffff without hanging or returning 0.
	wl := &xWriteLauncher{id: 0x7fffffff}
	if id := wl.getId(); id != 1 {
		t.Fatalf("expected wrap across 0x7fffffff -> 1, got %d", id)
	}
	wl.id = 0xffffffff
	if id := wl.getId(); id != 1 {
		t.Fatalf("expected wrap across 0xffffffff -> 1, got %d", id)
	}
}

func TestRawSession_KeepLiveClosesHalfOpenSession(t *testing.T) {
	// Use a TCP loopback socket where the server accepts and drains incoming ping frames
	// without ever sending pong replies, simulating a half-open / unresponsive peer.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()

	cliConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cliConn.Close()

	sess := NewSession(SessionConfig{
		RWC:      cliConn,
		KeepLive: 30 * time.Millisecond,
		Ctx:      context.Background(),
	})
	defer sess.Close()

	select {
	case <-sess.Context().Done():
		// Expected: keepLive closed the half-open session after 3 missed pings.
	case <-time.After(2 * time.Second):
		t.Fatalf("expected KeepLive to close half-open session after 3 missed pings, but session stayed open")
	}
	<-srvDone
}

package nxrpcbackend

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func init() {
	pcrypto.RegisterAll()
}

func testCryptoConfig() []model.CryptoConfig {
	return []model.CryptoConfig{{
		Crypto:  "aes-256-gcm",
		KeyRaws: []string{"0123456789abcdef0123456789abcdef"},
	}}
}

func TestForwardBackendEcho(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srvBackend, err := NewForwardBackend(ctx, Config{
		NetworkConfigs: [][]model.NetworkConfig{{{Network: "tcp", Address: "127.0.0.1:0"}}},
		CryptoConfigs:  testCryptoConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvBackend.Close()

	ln, err := srvBackend.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "ep-fwd"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cliBackend, err := NewForwardBackend(ctx, Config{
		NetworkConfigs: [][]model.NetworkConfig{{{Network: "tcp", Address: srvBackend.Addr().String()}}},
		CryptoConfigs:  testCryptoConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliBackend.Close()

	conn, err := cliBackend.DialStream(ctx, nxtransport.DialOptions{Target: "ep-fwd"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if conn.PathType() != string(nxtransport.ModeNxRPC) {
		t.Fatalf("PathType = %q, want %q", conn.PathType(), nxtransport.ModeNxRPC)
	}
	payload := bytes.Repeat([]byte("nxrpc-forward-payload-"), 4096) // ~90KB
	go func() {
		_, _ = conn.Write(payload)
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read full: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("forward echo mismatch")
	}
}

func TestReverseBackendEcho(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	revSrv, err := NewReverseServerBackend(ctx, Config{
		NetworkConfigs: [][]model.NetworkConfig{{{Network: "tcp", Address: "127.0.0.1:0"}}},
		CryptoConfigs:  testCryptoConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer revSrv.Close()

	revCli, err := NewReverseClientBackend(ctx, Config{
		NetworkConfigs: [][]model.NetworkConfig{{{Network: "tcp", Address: revSrv.Addr().String()}}},
		CryptoConfigs:  testCryptoConfig(),
		RegisterKey:    "agent-nas",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer revCli.Close()

	ln, err := revCli.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "agent-nas"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	if err := revSrv.WaitRegistered(ctx, "agent-nas"); err != nil {
		t.Fatalf("wait agent register: %v", err)
	}

	conn, err := revSrv.DialStream(ctx, nxtransport.DialOptions{Target: "agent-nas"})
	if err != nil {
		t.Fatalf("reverse dial: %v", err)
	}
	defer conn.Close()

	if conn.PathType() != string(nxtransport.ModeNxRPCReverse) {
		t.Fatalf("PathType = %q, want %q", conn.PathType(), nxtransport.ModeNxRPCReverse)
	}
	payload := bytes.Repeat([]byte("nxrpc-reverse-payload-"), 4096) // ~90KB
	go func() {
		_, _ = conn.Write(payload)
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read full: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("reverse echo mismatch")
	}
}

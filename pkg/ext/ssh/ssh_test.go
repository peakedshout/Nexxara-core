package ssh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func TestSSHKeygenAndForwardTransport_BidirectionalAndSecurity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Generate Ed25519 keypairs for server host key and client auth key via registered handler.
	hostKP, err := generateSSHEd25519Keypair(model.KeygenRequest{Type: "ssh_ed25519"})
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	clientKP, err := generateSSHEd25519Keypair(model.KeygenRequest{Type: "ssh_ed25519"})
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	if !strings.HasPrefix(hostKP.ShortID, "SHA256:") || !strings.HasPrefix(clientKP.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected keygen output: fp=%q pub=%q", hostKP.ShortID, clientKP.PublicKey)
	}

	// 2. Start forwarding-only ssh_forward server via kernel registry.
	srvMT, err := kernel.DefaultRegistry().BuildTransport(ctx, "inst-srv", "", model.XrayTransportBackendConfig{
		Name: "ssh-srv",
		Type: "ssh_forward",
		SSH: &model.SSHTransportConfig{
			ListenAddr:     "127.0.0.1:0",
			HostKeyPEM:     hostKP.PrivateKey,
			AuthorizedKeys: []string{clientKP.PublicKey},
			AllowedUsers:   []string{"ops"},
		},
	})
	if err != nil {
		t.Fatalf("BuildTransport ssh_forward server: %v", err)
	}
	defer srvMT.Transport.Close()

	ln, err := srvMT.Transport.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "service:echo"})
	if err != nil {
		t.Fatalf("ListenStream: %v", err)
	}
	defer ln.Close()

	ftSrv := srvMT.Transport.(*forwardTransport)
	srvAddr := ftSrv.ListenAddr()
	if srvAddr == "" || ftSrv.HostKeyFingerprint() != hostKP.ShortID {
		t.Fatalf("unexpected server addr=%q fp=%q want=%q", srvAddr, ftSrv.HostKeyFingerprint(), hostKP.ShortID)
	}

	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, rerr := io.ReadAll(conn)
				if rerr == nil && len(data) > 0 {
					_, _ = conn.Write(append([]byte("ECHO:"), data...))
				}
			}(c)
		}
	}()

	// 3. Build ssh_forward client pinned strictly to server SHA256 fingerprint and open concurrent streams.
	cliMT, err := kernel.DefaultRegistry().BuildTransport(ctx, "inst-cli", "", model.XrayTransportBackendConfig{
		Name: "ssh-cli",
		Type: "ssh_forward",
		SSH: &model.SSHTransportConfig{
			Addr:               srvAddr,
			Username:           "ops",
			PrivateKeyPEM:      clientKP.PrivateKey,
			HostKeyFingerprint: hostKP.ShortID,
			KeepAliveSec:       5,
		},
	})
	if err != nil {
		t.Fatalf("BuildTransport ssh_forward client: %v", err)
	}
	defer cliMT.Transport.Close()

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sc, derr := cliMT.Transport.DialStream(ctx, nxtransport.DialOptions{
				EndpointKey: "service:echo",
			})
			if derr != nil {
				t.Errorf("stream %d DialStream failed: %v", idx, derr)
				return
			}
			defer sc.Close()
			if sc.PathType() != "ssh_forward" {
				t.Errorf("stream %d unexpected PathType %q", idx, sc.PathType())
			}
			msg := fmt.Sprintf("hello-ssh-%d", idx)
			if _, werr := sc.Write([]byte(msg)); werr != nil {
				t.Errorf("stream %d Write: %v", idx, werr)
				return
			}
			if cw, ok := sc.(nxtransport.CloseWriter); ok {
				_ = cw.CloseWrite()
			}
			reply, rerr := io.ReadAll(sc)
			if rerr != nil {
				t.Errorf("stream %d ReadAll: %v", idx, rerr)
				return
			}
			if string(reply) != "ECHO:"+msg {
				t.Errorf("stream %d reply=%q want %q", idx, string(reply), "ECHO:"+msg)
			}
		}(i)
	}
	wg.Wait()

	// 4. Security check: shell "session" channel MUST be rejected with ssh.Prohibited.
	signer, err := xssh.ParsePrivateKey([]byte(clientKP.PrivateKey))
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	rawCli, err := dialSSHClient(ctx, srvAddr, &xssh.ClientConfig{
		User:            "ops",
		Auth:            []xssh.AuthMethod{xssh.PublicKeys(signer)},
		HostKeyCallback: xssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}, false)
	if err != nil {
		t.Fatalf("raw ssh dial: %v", err)
	}
	defer rawCli.Close()
	if _, serr := rawCli.NewSession(); serr == nil {
		t.Fatalf("expected forwarding-only SSH server to reject shell session channel")
	}

	// 5. Security check: client MUST fail closed when host key verification is omitted or mismatched.
	badClientNoPin, err := newForwardTransport(ctx, "", &model.SSHTransportConfig{
		Addr:          srvAddr,
		Username:      "ops",
		PrivateKeyPEM: clientKP.PrivateKey,
	})
	if err != nil {
		t.Fatalf("newForwardTransport: %v", err)
	}
	defer badClientNoPin.Close()
	if _, derr := badClientNoPin.DialStream(ctx, nxtransport.DialOptions{EndpointKey: "service:echo"}); derr == nil {
		t.Fatalf("expected client without host key verification to fail closed")
	}

	badClientWrongPin, err := newForwardTransport(ctx, "", &model.SSHTransportConfig{
		Addr:               srvAddr,
		Username:           "ops",
		PrivateKeyPEM:      clientKP.PrivateKey,
		HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	})
	if err != nil {
		t.Fatalf("newForwardTransport wrong pin: %v", err)
	}
	defer badClientWrongPin.Close()
	if _, derr := badClientWrongPin.DialStream(ctx, nxtransport.DialOptions{EndpointKey: "service:echo"}); derr == nil {
		t.Fatalf("expected client with mismatched host key fingerprint to fail")
	}
}

func TestSSHReverseTransport_ServerAndClientRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	hostKP, err := generateSSHEd25519Keypair(model.KeygenRequest{Type: "ssh_ed25519"})
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	agentKP, err := generateSSHEd25519Keypair(model.KeygenRequest{Type: "ssh_ed25519"})
	if err != nil {
		t.Fatalf("generate agent key: %v", err)
	}

	// 1. Start public ssh_reverse_server.
	srvMT, err := kernel.DefaultRegistry().BuildTransport(ctx, "inst-pub", "", model.XrayTransportBackendConfig{
		Name: "rev-srv",
		Type: "ssh_reverse_server",
		SSH: &model.SSHTransportConfig{
			ListenAddr:     "127.0.0.1:0",
			HostKeyPEM:     hostKP.PrivateKey,
			AuthorizedKeys: []string{agentKP.PublicKey},
			AllowedUsers:   []string{"nat-agent"},
		},
	})
	if err != nil {
		t.Fatalf("BuildTransport ssh_reverse_server: %v", err)
	}
	defer srvMT.Transport.Close()
	rs := srvMT.Transport.(*reverseServerTransport)

	// 2. Start inner NAT ssh_reverse_client dialing outbound and registering tcpip-forward.
	cliMT, err := kernel.DefaultRegistry().BuildTransport(ctx, "inst-nat", "", model.XrayTransportBackendConfig{
		Name: "rev-cli",
		Type: "ssh_reverse_client",
		SSH: &model.SSHTransportConfig{
			Addr:               rs.ListenAddr(),
			Username:           "nat-agent",
			PrivateKeyPEM:      agentKP.PrivateKey,
			HostKeyFingerprint: hostKP.ShortID,
			RemoteBind:         "internal-nas:0",
			KeepAliveSec:       5,
		},
	})
	if err != nil {
		t.Fatalf("BuildTransport ssh_reverse_client: %v", err)
	}
	defer cliMT.Transport.Close()

	revLn, err := cliMT.Transport.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "internal-nas"})
	if err != nil {
		t.Fatalf("reverse ListenStream: %v", err)
	}
	defer revLn.Close()

	go func() {
		for {
			c, aerr := revLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				n, rerr := conn.Read(buf)
				if rerr == nil && n > 0 {
					_, _ = conn.Write(append([]byte("REV:"), buf[:n]...))
				}
			}(c)
		}
	}()

	// 3. Wait until reverse binding registers, then dial from public ssh_reverse_server into NAT agent.
	var sc nxtransport.StreamConn
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		sc, err = srvMT.Transport.DialStream(ctx, nxtransport.DialOptions{Target: "internal-nas"})
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("reverse DialStream failed: %v", err)
	}
	defer sc.Close()
	if sc.PathType() != "ssh_reverse" {
		t.Fatalf("unexpected reverse PathType %q", sc.PathType())
	}
	if _, err := sc.Write([]byte("ping-nat")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	reply := make([]byte, 32)
	n, err := sc.Read(reply)
	if err != nil || string(reply[:n]) != "REV:ping-nat" {
		t.Fatalf("unexpected reverse reply %q err=%v", string(reply[:n]), err)
	}
}

func TestSSHForward_OpenChannelErrorPreservesActiveStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	hostKP, err := generateSSHEd25519Keypair(model.KeygenRequest{Type: "ssh_ed25519"})
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	clientKP, err := generateSSHEd25519Keypair(model.KeygenRequest{Type: "ssh_ed25519"})
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}

	srv, err := newForwardTransport(ctx, "", &model.SSHTransportConfig{
		ListenAddr:     "127.0.0.1:0",
		HostKeyPEM:     hostKP.PrivateKey,
		AuthorizedKeys: []string{clientKP.PublicKey},
		AllowedUsers:   []string{"ops"},
	})
	if err != nil {
		t.Fatalf("newForwardTransport srv: %v", err)
	}
	defer srv.Close()

	// Register two distinct listeners so unmatched targets are explicitly rejected with OpenChannelError.
	lnOK, err := srv.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "service:ok"})
	if err != nil {
		t.Fatalf("ListenStream ok: %v", err)
	}
	defer lnOK.Close()
	lnAux, err := srv.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "service:aux"})
	if err != nil {
		t.Fatalf("ListenStream aux: %v", err)
	}
	defer lnAux.Close()

	go func() {
		for {
			c, aerr := lnOK.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write(buf[:n])
					}
					if rerr != nil {
						return
					}
				}
			}(c)
		}
	}()

	cli, err := newForwardTransport(ctx, "", &model.SSHTransportConfig{
		Addr:               srv.ListenAddr(),
		Username:           "ops",
		PrivateKeyPEM:      clientKP.PrivateKey,
		HostKeyFingerprint: hostKP.ShortID,
	})
	if err != nil {
		t.Fatalf("newForwardTransport cli: %v", err)
	}
	defer cli.Close()

	// Open a long-lived active stream on the shared SSH connection.
	active, err := cli.DialStream(ctx, nxtransport.DialOptions{EndpointKey: "service:ok"})
	if err != nil {
		t.Fatalf("DialStream active: %v", err)
	}
	defer active.Close()

	cli.clientMu.Lock()
	origSSHClient := cli.client
	cli.clientMu.Unlock()

	if _, err := active.Write([]byte("before")); err != nil {
		t.Fatalf("write before: %v", err)
	}
	buf := make([]byte, 32)
	n, err := active.Read(buf)
	if err != nil || string(buf[:n]) != "before" {
		t.Fatalf("read before=%q err=%v", string(buf[:n]), err)
	}

	// Dial an unregistered target -> triggers *xssh.OpenChannelError; MUST NOT close the shared SSH client.
	_, err = cli.DialStream(ctx, nxtransport.DialOptions{EndpointKey: "service:denied"})
	var openErr *xssh.OpenChannelError
	if err == nil || !errors.As(err, &openErr) {
		t.Fatalf("expected *ssh.OpenChannelError for rejected target, got %v", err)
	}

	cli.clientMu.Lock()
	afterSSHClient := cli.client
	cli.clientMu.Unlock()
	if afterSSHClient != origSSHClient {
		t.Fatalf("shared SSH client was torn down on OpenChannelError")
	}

	// Verify the existing active stream continues exchanging traffic without interruption.
	if _, err := active.Write([]byte("after")); err != nil {
		t.Fatalf("write after OpenChannelError failed: %v", err)
	}
	n, err = active.Read(buf)
	if err != nil || string(buf[:n]) != "after" {
		t.Fatalf("read after=%q err=%v", string(buf[:n]), err)
	}
}

func TestSSHPresetTemplates_ValidateCleanly(t *testing.T) {
	templates := sshPresetTemplates()
	if len(templates) == 0 {
		t.Fatal("expected non-empty ssh preset templates")
	}
	for name, tpl := range templates {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(tpl)
			if err != nil {
				t.Fatalf("marshal template %q: %v", name, err)
			}
			var sc model.ServiceConfig
			if err := model.LoadConfigOnly(raw, &sc); err != nil {
				t.Fatalf("LoadConfigOnly template %q: %v", name, err)
			}
			if err := sc.Checkout(context.Background()); err != nil {
				t.Fatalf("template %q failed ServiceConfig.Checkout(): %v", name, err)
			}
		})
	}
}

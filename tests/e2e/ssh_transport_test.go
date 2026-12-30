package e2e

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"

	_ "github.com/peakedshout/Nexxara-core/pkg/ext/forward"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/proxy"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/ssh"
)

// TestE2E_ProxyRawTransportOverSSHForward verifies that engine:proxy with outbound protocol "transport"
// dials a destination directly through an ssh_forward transport backend (same flow as dialing stock sshd).
func TestE2E_ProxyRawTransportOverSSHForward(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Target echo TCP server representing an upstream internet/LAN service.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, aerr := targetLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 128)
				n, rerr := conn.Read(buf)
				if rerr == nil && n > 0 {
					_, _ = conn.Write(append([]byte("UPSTREAM:"), buf[:n]...))
				}
			}(c)
		}
	}()

	// 2. Generate SSH host and client Ed25519 keys via kernel keygen registry.
	hostKP, ok, err := kernel.DefaultRegistry().GenerateKey("ssh_ed25519", model.KeygenRequest{Type: "ssh_ed25519"})
	if err != nil || !ok {
		t.Fatalf("GenerateKey host: ok=%v err=%v", ok, err)
	}
	clientKP, ok, err := kernel.DefaultRegistry().GenerateKey("ssh_ed25519", model.KeygenRequest{Type: "ssh_ed25519"})
	if err != nil || !ok {
		t.Fatalf("GenerateKey client: ok=%v err=%v", ok, err)
	}

	// 3. Start an ssh_forward server forwarding accepted direct-tcpip channels to targetLn.
	srvMT, err := kernel.DefaultRegistry().BuildTransport(ctx, "ssh-bastion-e2e", "", model.XrayTransportBackendConfig{
		Name: "bastion",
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

	sshLn, err := srvMT.Transport.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "*"})
	if err != nil {
		t.Fatalf("ListenStream: %v", err)
	}
	defer sshLn.Close()
	go func() {
		for {
			chConn, aerr := sshLn.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				up, derr := net.DialTimeout("tcp", c.LocalAddr().String(), 3*time.Second)
				if derr != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}(chConn)
		}
	}()

	// 4. Pick a free local port for engine:proxy SOCKS5 inbound and start proxy using ssh_forward transport.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe port: %v", err)
	}
	proxyAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	svcCfg := &model.ServiceConfig{
		ConfigTag:  model.ConfigTagService,
		Enable:     true,
		InstanceID: "proxy-via-ssh-e2e",
		Engine:     model.EngineProxy,
		Transports: []model.XrayTransportBackendConfig{
			{
				Name: "bastion-ssh",
				Type: "ssh_forward",
				SSH: &model.SSHTransportConfig{
					Addr:               sshLn.Addr().String(),
					Username:           "ops",
					PrivateKeyPEM:      clientKP.PrivateKey,
					HostKeyFingerprint: hostKP.ShortID,
				},
			},
		},
	}
	if err := svcCfg.SetProxyConfig(&model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{
			{Tag: "socks-in", Protocol: "socks5", Listen: proxyAddr, DefaultOutbound: "via-ssh"},
		},
		Outbounds: []model.ProxyOutboundConfig{
			{Tag: "via-ssh", Protocol: "transport", Backend: "bastion-ssh"},
		},
	}); err != nil {
		t.Fatalf("SetProxyConfig: %v", err)
	}
	eng, err := kernel.DefaultRegistry().NewEngine(ctx, svcCfg.InstanceID, svcCfg)
	if err != nil {
		t.Fatalf("NewEngine proxy: %v", err)
	}
	defer eng.Close()

	// 5. Connect via SOCKS5 to targetLn through engine:proxy -> ssh_forward -> upstream echo server.
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// SOCKS5 greeting (no-auth).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	greet := make([]byte, 2)
	if _, err := io.ReadFull(br, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("socks5 greeting failed: %v %x", err, greet)
	}

	// SOCKS5 CONNECT to targetLn IPv4:port.
	tHost, tPortStr, _ := net.SplitHostPort(targetLn.Addr().String())
	tPort, _ := strconv.Atoi(tPortStr)
	ip4 := net.ParseIP(tHost).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], 0, 0}
	binary.BigEndian.PutUint16(req[8:10], uint16(tPort))
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(br, resp); err != nil || resp[1] != 0x00 {
		t.Fatalf("socks5 connect failed: %v %x", err, resp)
	}

	if _, err := conn.Write([]byte("hello-via-ssh-bastion")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 64)
	n, err := br.Read(got)
	if err != nil || string(got[:n]) != "UPSTREAM:hello-via-ssh-bastion" {
		t.Fatalf("unexpected upstream reply %q err=%v", string(got[:n]), err)
	}
}

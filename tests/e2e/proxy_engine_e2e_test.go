package e2e

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// TestE2E_NativeProxyEngine_XraylessSeedBinary_MixedSocksHTTPUDPSniffingAndRouting verifies
// the standalone `engine: proxy` extension running across 3 isolated Xray-less `nexxara-seed`
// OS processes (`-tags "no_xray no_nxrpc"`):
//  1. Seed boots with dual-stack tcp:// + udp:// listeners, auxProbe, and ACL allowing `egress:*`.
//  2. Outbound-only Exit Member exposes `egress:default` via native `engine: proxy` (zero Xray/VLESS).
//  3. Outbound-only Leaf Client binds a single `mixed` port with TLS SNI / HTTP Host sniffing and
//     split-routing (`blocked.test -> block`, `default -> egress:default`), verifying over real P2P:
//     - Plain HTTP GET via mixed port
//     - HTTP CONNECT TCP tunnel via mixed port
//     - SOCKS5 TCP CONNECT with TLS SNI `blocked.test` (rejected by sniffed domain rule)
//     - SOCKS5 TCP CONNECT with TLS SNI `egress.test` (forwarded over P2P cluster egress)
//     - SOCKS5 UDP ASSOCIATE datagrams forwarded over P2P cluster egress
//  4. Live HTTP inspection verifies `/api/v1/instances` (`engine: "proxy"`), `/api/v1/sessions`
//     (TCP & UDP records with `pathType: "p2p"`), and `/api/v1/templates` (`proxy-mixed` / `proxy-exit`).
func TestE2E_NativeProxyEngine_XraylessSeedBinary_MixedSocksHTTPUDPSniffingAndRouting(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	workDir := t.TempDir()
	binPath := filepath.Join(workDir, "nexxara-seed")
	buildCmd := exec.Command("go", "build", "-tags", "no_xray no_nxrpc", "-o", binPath, "./cmd/nexxara")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build nexxara-seed: %v\n%s", err, out)
	}

	// Backend targets reachable by Exit Member: HTTP server, TCP echo, TLS echo, and UDP echo.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "proxy-http-ok:%s", r.URL.Path)
		}),
	}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEchoLn.Close()
	go func() {
		for {
			c, aerr := tcpEchoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	tlsCert := generateE2ESelfSignedCert(t, "egress.test")
	tlsEchoLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsEchoLn.Close()
	go func() {
		for {
			c, aerr := tlsEchoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEchoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEchoPC.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, ra, rerr := udpEchoPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpEchoPC.WriteTo(buf[:n], ra)
		}
	}()

	seedAPIPort := freeLocalPort(t)
	seedClusterPort := freeLocalPort(t)
	seedAuxPort := freeLocalPort(t)
	exitAPIPort := freeLocalPort(t)
	leafAPIPort := freeLocalPort(t)
	leafMixedPort := freeLocalPort(t)

	// 1. Bootstrap CA & Seed.
	seedDir := filepath.Join(workDir, "seed")
	if err := os.MkdirAll(filepath.Join(seedDir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	runBin(t, binPath, "ca", "init", "--cluster", "proxy-e2e-mesh", "--out", seedDir)
	runBin(t, binPath, "ca", "sign",
		"--ca-cert", filepath.Join(seedDir, "ca.crt"),
		"--ca-key", filepath.Join(seedDir, "ca.key"),
		"--key", filepath.Join(seedDir, "node.key"),
		"--name", "seed-1",
		"--tier", "seed",
		"--infra", "signal,relay",
		"--out", filepath.Join(seedDir, "node.crt"),
	)

	const seedToken = "proxy-e2e-seed-token"
	seedYAML := fmt.Sprintf(`_nexxara: manager
localDir: .
addr: 127.0.0.1:0
linkMode: 0
identity:
  keyPath: ./node.key
  certPath: ./node.crt
  caCertPath: ./ca.crt
  caKeyPath: ./ca.key
api:
  listenAddr: 127.0.0.1:%d
  bearerToken: %s
cluster:
  enable: true
  clusterName: proxy-e2e-mesh
  nodeName: seed-1
  tier: seed
  listen:
    - addr: tcp://127.0.0.1:%d
      advertise: 127.0.0.1
    - addr: udp://127.0.0.1:%d
  capabilities:
    signal:
      enable: true
      auxProbe:
        - addr: tcp://127.0.0.1:%d
          advertise: 127.0.0.1
        - addr: udp://127.0.0.1:%d
    relay:
      enable: true
`, seedAPIPort, seedToken, seedClusterPort, seedClusterPort, seedAuxPort, seedAuxPort)
	seedCfgPath := filepath.Join(seedDir, "manager.yaml")
	if err := os.WriteFile(seedCfgPath, []byte(seedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	seedRTYAML := `reachability: public
leaseTtlSeconds: 15
syncIntervalSec: 1
acls:
  - id: allow-leaf-egress
    subjectTags: ["client"]
    allowExports: ["egress:*"]
    quota: "200Mbps"
`
	if err := model.WriteWorkspaceFile(seedDir, model.RuntimeRelPath("cluster.yaml"), []byte(seedRTYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	seedAPI := fmt.Sprintf("http://127.0.0.1:%d", seedAPIPort)
	stopSeed := startNexxaraProc(t, binPath, seedCfgPath, seedAPI, seedToken)
	defer stopSeed()

	// 2. Enroll Exit Member and Leaf Client.
	seedEndpoint := fmt.Sprintf("127.0.0.1:%d", seedAPIPort)
	exitInvOut := runBin(t, binPath, "-e", seedEndpoint, "--token", seedToken, "-o", "json",
		"cluster", "invite", "--tier", "member", "--name", "exit-egress", "--uses", "1")
	var exitInv model.ClusterInviteView
	if err := json.Unmarshal([]byte(exitInvOut), &exitInv); err != nil {
		t.Fatalf("unmarshal exit invite: %v\n%s", err, exitInvOut)
	}
	leafInvOut := runBin(t, binPath, "-e", seedEndpoint, "--token", seedToken, "-o", "json",
		"cluster", "invite", "--tier", "leaf", "--name", "leaf-proxy", "--tags", "client", "--uses", "1")
	var leafInv model.ClusterInviteView
	if err := json.Unmarshal([]byte(leafInvOut), &leafInv); err != nil {
		t.Fatalf("unmarshal leaf invite: %v\n%s", err, leafInvOut)
	}

	// 3. Enroll Exit Member and Leaf Client using `--api-listen` & `--reachability outbound_only`.
	exitDir := filepath.Join(workDir, "exit")
	leafDir := filepath.Join(workDir, "leaf")
	runBin(t, binPath, "join", exitInv.JoinToken, exitDir,
		"--api-listen", fmt.Sprintf("127.0.0.1:%d", exitAPIPort),
		"--reachability", "outbound_only")
	runBin(t, binPath, "join", leafInv.JoinToken, leafDir,
		"--api-listen", fmt.Sprintf("127.0.0.1:%d", leafAPIPort),
		"--reachability", "outbound_only")

	exitSvcYAML := `_nexxara: service
enable: true
instanceId: native-proxy-exit
engine: proxy
inbounds:
  - tag: egress-in
    protocol: cluster
    endpoint: egress:default
    networks: ["tcp", "udp"]
outbounds:
  - tag: direct
    protocol: direct
routing:
  defaultOutbound: direct
`
	if err := os.WriteFile(filepath.Join(exitDir, "service", "proxy.yaml"), []byte(exitSvcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	mixedAddr := fmt.Sprintf("127.0.0.1:%d", leafMixedPort)
	leafSvcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: native-proxy-entry
engine: proxy
inbounds:
  - tag: local-mixed
    protocol: mixed
    listen: %s
    sniffing:
      enable: true
      routeOnly: true
outbounds:
  - tag: cluster-egress
    protocol: cluster
    target: egress:default
    mode: auto
  - tag: block
    protocol: block
routing:
  defaultOutbound: cluster-egress
  rules:
    - domains: ["blocked.test"]
      outbound: block
`, mixedAddr)
	if err := os.WriteFile(filepath.Join(leafDir, "service", "proxy.yaml"), []byte(leafSvcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	exitCfgPath := filepath.Join(exitDir, "manager.yaml")
	leafCfgPath := filepath.Join(leafDir, "manager.yaml")
	exitToken := readBearerTokenFromYAML(t, exitCfgPath)
	leafToken := readBearerTokenFromYAML(t, leafCfgPath)
	exitAPI := fmt.Sprintf("http://127.0.0.1:%d", exitAPIPort)
	leafAPI := fmt.Sprintf("http://127.0.0.1:%d", leafAPIPort)

	stopExit := startNexxaraProc(t, binPath, exitCfgPath, exitAPI, exitToken)
	defer stopExit()
	stopLeaf := startNexxaraProc(t, binPath, leafCfgPath, leafAPI, leafToken)
	defer stopLeaf()

	// Wait until Leaf has a grant and sees Exit Member's live export `egress:default`.
	deadline := time.Now().Add(12 * time.Second)
	converged := false
	for time.Now().Before(deadline) {
		var st model.ClusterStatusView
		if err := getJSON(leafAPI+"/api/v1/cluster/status", leafToken, &st); err == nil && st.HasGrant {
			var nodes []model.ClusterNodeView
			if err := getJSON(leafAPI+"/api/v1/cluster/nodes", leafToken, &nodes); err == nil {
				for _, n := range nodes {
					if n.NodeName == "exit-egress" {
						for _, exp := range n.Exports {
							if exp.Kind == model.ClusterExportEgress && exp.Name == "default" {
								converged = true
								break
							}
						}
					}
				}
			}
		}
		if converged {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !converged {
		var seedNodes []model.ClusterNodeView
		_ = getJSON(seedAPI+"/api/v1/cluster/nodes", seedToken, &seedNodes)
		t.Fatalf("timed out waiting for leaf to discover egress:default; seedNodes=%+v", seedNodes)
	}

	// 5. Verify plain HTTP GET through `mixed` -> P2P cluster egress -> httpSrv.
	proxyURL, _ := url.Parse("http://" + mixedAddr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	resp, err := client.Get("http://" + httpLn.Addr().String() + "/hello")
	if err != nil {
		t.Fatalf("plain HTTP GET via mixed proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "proxy-http-ok:/hello" {
		t.Fatalf("unexpected plain HTTP body: %q", string(body))
	}

	// 6. Verify HTTP CONNECT through `mixed` -> P2P cluster egress -> tcpEchoLn.
	hc, err := e2eDialHTTPConnect(mixedAddr, tcpEchoLn.Addr().String())
	if err != nil {
		t.Fatalf("HTTP CONNECT via mixed proxy failed: %v", err)
	}
	if _, err := hc.Write([]byte("e2e-connect-ok")); err != nil {
		t.Fatal(err)
	}
	gotConnect := make([]byte, len("e2e-connect-ok"))
	if _, err := io.ReadFull(hc, gotConnect); err != nil {
		t.Fatalf("read HTTP CONNECT echo: %v", err)
	}
	_ = hc.Close()
	if string(gotConnect) != "e2e-connect-ok" {
		t.Fatalf("HTTP CONNECT mismatch: got %q", gotConnect)
	}

	// 7. Verify SOCKS5 TCP + TLS SNI sniffing split-routing (`blocked.test` blocked, `egress.test` allowed).
	blockedConn, err := e2eDialSocks5TCP(mixedAddr, tlsEchoLn.Addr().String())
	if err != nil {
		t.Fatalf("socks5 dial for blocked.test failed: %v", err)
	}
	blockedTLS := tls.Client(blockedConn, &tls.Config{ServerName: "blocked.test", InsecureSkipVerify: true})
	_ = blockedTLS.SetDeadline(time.Now().Add(3 * time.Second))
	if err := blockedTLS.Handshake(); err == nil {
		t.Fatal("expected blocked.test SNI to be rejected by routing rule")
	}
	_ = blockedTLS.Close()

	okConn, err := e2eDialSocks5TCP(mixedAddr, tlsEchoLn.Addr().String())
	if err != nil {
		t.Fatalf("socks5 dial for egress.test failed: %v", err)
	}
	okTLS := tls.Client(okConn, &tls.Config{ServerName: "egress.test", InsecureSkipVerify: true})
	_ = okTLS.SetDeadline(time.Now().Add(5 * time.Second))
	if err := okTLS.Handshake(); err != nil {
		t.Fatalf("TLS handshake for egress.test via SOCKS5 failed: %v", err)
	}
	if _, err := okTLS.Write([]byte("e2e-sni-ok")); err != nil {
		t.Fatal(err)
	}
	gotSNI := make([]byte, len("e2e-sni-ok"))
	if _, err := io.ReadFull(okTLS, gotSNI); err != nil {
		t.Fatalf("read TLS SNI echo: %v", err)
	}
	_ = okTLS.Close()
	if string(gotSNI) != "e2e-sni-ok" {
		t.Fatalf("TLS SNI echo mismatch: got %q", gotSNI)
	}

	// 8. Verify SOCKS5 UDP ASSOCIATE through `mixed` -> P2P cluster egress -> udpEchoPC.
	gotUDP, err := e2eRoundTripSocks5UDP(mixedAddr, udpEchoPC.LocalAddr().String(), []byte("e2e-socks5-udp-ok"))
	if err != nil {
		t.Fatalf("SOCKS5 UDP ASSOCIATE E2E failed: %v", err)
	}
	if string(gotUDP) != "e2e-socks5-udp-ok" {
		t.Fatalf("SOCKS5 UDP echo mismatch: got %q", gotUDP)
	}

	// 9. Inspect live management API on Leaf (`instances`, `sessions`, `templates`).
	var instances []model.ViewManagerLinkUnit
	if err := getJSON(leafAPI+"/api/v1/instances", leafToken, &instances); err != nil {
		t.Fatalf("GET /instances: %v", err)
	}
	if len(instances) != 1 || instances[0].Engine != model.EngineProxy {
		t.Fatalf("expected 1 proxy instance, got %+v", instances)
	}

	var sessions []model.LocalSessionRecord
	if err := getJSON(leafAPI+"/api/v1/sessions", leafToken, &sessions); err != nil {
		t.Fatalf("GET /sessions: %v", err)
	}
	var seenTCPP2P, seenUDPP2P, seenSniffed bool
	for _, s := range sessions {
		if s.Network == "tcp" && s.PathType == "p2p" {
			seenTCPP2P = true
		}
		if s.Network == "udp" && s.PathType == "p2p" {
			seenUDPP2P = true
		}
		if strings.HasPrefix(s.DstAddr, "egress.test:") {
			seenSniffed = true
		}
	}
	if !seenTCPP2P || !seenUDPP2P || !seenSniffed {
		t.Fatalf("expected P2P TCP + P2P UDP + sniffed egress.test session on Xray-less seed binary, got seenTCPP2P=%v seenUDPP2P=%v seenSniffed=%v sessions=%+v",
			seenTCPP2P, seenUDPP2P, seenSniffed, sessions)
	}

	var templates map[string]any
	if err := getJSON(leafAPI+"/api/v1/templates", leafToken, &templates); err != nil {
		t.Fatalf("GET /templates: %v", err)
	}
	presets, _ := templates["presets"].(map[string]any)
	if presets["proxy-mixed"] == nil || presets["proxy-exit"] == nil {
		t.Fatalf("expected proxy-mixed and proxy-exit templates, got keys=%v", presets)
	}
}

func e2eDialHTTPConnect(proxyAddr, targetAddr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !strings.Contains(line, "200") {
		_ = conn.Close()
		return nil, fmt.Errorf("CONNECT rejected: %s", strings.TrimSpace(line))
	}
	for {
		hl, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if hl == "\r\n" || hl == "\n" {
			break
		}
	}
	return conn, nil
}

func e2eDialSocks5TCP(proxyAddr, targetAddr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil || sel[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 greeting failed: %v %x", err, sel)
	}
	h, ps, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	port, _ := strconv.Atoi(ps)
	ip4 := net.ParseIP(h).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(port >> 8), byte(port)}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed: %v %x", err, rep)
	}
	return conn, nil
}

func e2eRoundTripSocks5UDP(proxyAddr, targetAddr string, payload []byte) ([]byte, error) {
	ctrl, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer ctrl.Close()
	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	var sel [2]byte
	if _, err := io.ReadFull(ctrl, sel[:]); err != nil || sel[1] != 0x00 {
		return nil, fmt.Errorf("socks5 udp greeting failed: %v %x", err, sel)
	}
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := io.ReadFull(ctrl, rep[:]); err != nil || rep[1] != 0x00 {
		return nil, fmt.Errorf("socks5 udp associate failed: %v %x", err, rep)
	}
	relayIP := net.IP(rep[4:8]).String()
	relayPort := binary.BigEndian.Uint16(rep[8:10])
	udpConn, err := net.DialTimeout("udp", net.JoinHostPort(relayIP, strconv.Itoa(int(relayPort))), 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer udpConn.Close()

	h, ps, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(ps)
	ip4 := net.ParseIP(h).To4()
	pkt := []byte{0, 0, 0, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(port >> 8), byte(port)}
	pkt = append(pkt, payload...)
	_ = udpConn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := udpConn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := udpConn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 10 {
		return nil, fmt.Errorf("short socks5 udp reply: %d", n)
	}
	return bytes.Clone(buf[10:n]), nil
}

func generateE2ESelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const (
	defaultSSHDialTimeout       = 15 * time.Second
	defaultSSHKeepAliveInterval = 20 * time.Second
	defaultSSHKeepAliveMissed   = 3
	defaultSSHServerBanner      = "SSH-2.0-Nexxara"
)

func effectiveDialTimeout(cfg *model.SSHTransportConfig) time.Duration {
	if cfg != nil && cfg.DialTimeoutSec > 0 {
		return time.Duration(cfg.DialTimeoutSec) * time.Second
	}
	return defaultSSHDialTimeout
}

func effectiveKeepAlive(cfg *model.SSHTransportConfig) (time.Duration, int) {
	interval := defaultSSHKeepAliveInterval
	missed := defaultSSHKeepAliveMissed
	if cfg != nil {
		if cfg.KeepAliveSec > 0 {
			interval = time.Duration(cfg.KeepAliveSec) * time.Second
		}
		if cfg.KeepAliveMaxMissed > 0 {
			missed = cfg.KeepAliveMaxMissed
		}
	}
	return interval, missed
}

func readWorkspaceOrLocalFile(baseDir, rawPath string) ([]byte, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return nil, errors.New("empty file path")
	}
	if strings.TrimSpace(baseDir) != "" {
		resolved, err := model.ResolvePathInWorkspace(baseDir, p)
		if err != nil {
			return nil, err
		}
		return os.ReadFile(resolved)
	}
	return os.ReadFile(p)
}

func parsePrivateKeySigner(pemBytes []byte, passphrase string) (xssh.Signer, error) {
	if passphrase != "" {
		return xssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
	}
	return xssh.ParsePrivateKey(pemBytes)
}

func buildSSHClientConfig(baseDir string, cfg *model.SSHTransportConfig) (*xssh.ClientConfig, error) {
	if cfg == nil {
		return nil, errors.New("ext/ssh: nil ssh config")
	}
	var auths []xssh.AuthMethod
	if pemStr := strings.TrimSpace(cfg.PrivateKeyPEM); pemStr != "" {
		signer, err := parsePrivateKeySigner([]byte(pemStr), cfg.PrivateKeyPass)
		if err != nil {
			return nil, fmt.Errorf("ext/ssh: parse privateKeyPem: %w", err)
		}
		auths = append(auths, xssh.PublicKeys(signer))
	} else if kp := strings.TrimSpace(cfg.PrivateKeyPath); kp != "" {
		raw, err := readWorkspaceOrLocalFile(baseDir, kp)
		if err != nil {
			return nil, fmt.Errorf("ext/ssh: read privateKeyPath %q: %w", kp, err)
		}
		signer, err := parsePrivateKeySigner(raw, cfg.PrivateKeyPass)
		if err != nil {
			return nil, fmt.Errorf("ext/ssh: parse privateKeyPath %q: %w", kp, err)
		}
		auths = append(auths, xssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		pw := cfg.Password
		auths = append(auths, xssh.Password(pw))
	}
	if len(auths) == 0 {
		return nil, errors.New("ext/ssh: client requires privateKeyPath, privateKeyPem, or password")
	}

	hostKeyCB, err := buildHostKeyCallback(baseDir, cfg)
	if err != nil {
		return nil, err
	}

	user := strings.TrimSpace(cfg.Username)
	if user == "" {
		user = "nexxara"
	}
	return &xssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: hostKeyCB,
		Timeout:         effectiveDialTimeout(cfg),
		ClientVersion:   defaultSSHServerBanner,
	}, nil
}

func buildHostKeyCallback(baseDir string, cfg *model.SSHTransportConfig) (xssh.HostKeyCallback, error) {
	if fp := strings.TrimSpace(cfg.HostKeyFingerprint); fp != "" {
		expected := normalizeFingerprint(fp)
		return func(_ string, _ net.Addr, key xssh.PublicKey) error {
			got := normalizeFingerprint(xssh.FingerprintSHA256(key))
			if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
				return fmt.Errorf("ext/ssh: host key fingerprint mismatch (got %s, want %s)", xssh.FingerprintSHA256(key), fp)
			}
			return nil
		}, nil
	}
	if khp := strings.TrimSpace(cfg.KnownHostsPath); khp != "" {
		raw, err := readWorkspaceOrLocalFile(baseDir, khp)
		if err != nil {
			return nil, fmt.Errorf("ext/ssh: read knownHostsPath %q: %w", khp, err)
		}
		allowed, err := parseKnownHostsKeys(raw)
		if err != nil {
			return nil, fmt.Errorf("ext/ssh: parse knownHostsPath %q: %w", khp, err)
		}
		if len(allowed) == 0 {
			return nil, fmt.Errorf("ext/ssh: knownHostsPath %q contains no valid host keys", khp)
		}
		return func(_ string, _ net.Addr, key xssh.PublicKey) error {
			want := key.Marshal()
			for _, k := range allowed {
				if bytes.Equal(k.Marshal(), want) {
					return nil
				}
			}
			return fmt.Errorf("ext/ssh: remote host key %s not present in knownHostsPath", xssh.FingerprintSHA256(key))
		}, nil
	}
	if cfg.InsecureSkipHostKey {
		return xssh.InsecureIgnoreHostKey(), nil
	}
	return nil, errors.New("ext/ssh: host key verification required (set hostKeyFingerprint, knownHostsPath, or explicit insecureSkipHostKey: true)")
}

func normalizeFingerprint(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "SHA256:")
	s = strings.TrimPrefix(s, "sha256:")
	return strings.TrimRight(s, "=")
}

func parseKnownHostsKeys(raw []byte) ([]xssh.PublicKey, error) {
	var out []xssh.PublicKey
	rest := raw
	for len(rest) > 0 {
		_, _, pub, _, next, err := xssh.ParseKnownHosts(rest)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if pub != nil {
			out = append(out, pub)
		}
		rest = next
	}
	return out, nil
}

func buildSSHServerConfig(baseDir string, cfg *model.SSHTransportConfig) (*xssh.ServerConfig, string, error) {
	if cfg == nil {
		return nil, "", errors.New("ext/ssh: nil ssh config")
	}

	allowedUsers := make(map[string]bool)
	for _, u := range cfg.AllowedUsers {
		if s := strings.TrimSpace(u); s != "" {
			allowedUsers[s] = true
		}
	}
	if len(allowedUsers) == 0 && strings.TrimSpace(cfg.Username) != "" {
		allowedUsers[strings.TrimSpace(cfg.Username)] = true
	}
	checkUser := func(u string) bool {
		if len(allowedUsers) == 0 {
			return true
		}
		return allowedUsers[u]
	}

	var authorizedKeys []xssh.PublicKey
	for i, line := range cfg.AuthorizedKeys {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		pub, _, _, _, err := xssh.ParseAuthorizedKey([]byte(trimmed))
		if err != nil {
			return nil, "", fmt.Errorf("ext/ssh: authorizedKeys[%d]: %w", i, err)
		}
		authorizedKeys = append(authorizedKeys, pub)
	}
	if akp := strings.TrimSpace(cfg.AuthorizedKeysPath); akp != "" {
		raw, err := readWorkspaceOrLocalFile(baseDir, akp)
		if err != nil {
			return nil, "", fmt.Errorf("ext/ssh: read authorizedKeysPath %q: %w", akp, err)
		}
		rest := raw
		for len(rest) > 0 {
			rest = bytes.TrimSpace(rest)
			if len(rest) == 0 {
				break
			}
			pub, _, _, next, err := xssh.ParseAuthorizedKey(rest)
			if err != nil {
				return nil, "", fmt.Errorf("ext/ssh: parse authorizedKeysPath %q: %w", akp, err)
			}
			authorizedKeys = append(authorizedKeys, pub)
			rest = next
		}
	}

	hasKeyAuth := len(authorizedKeys) > 0
	hasPassAuth := cfg.Password != ""
	if !hasKeyAuth && !hasPassAuth {
		return nil, "", errors.New("ext/ssh: server requires authorizedKeys, authorizedKeysPath, or password")
	}

	srvCfg := &xssh.ServerConfig{
		ServerVersion: defaultSSHServerBanner,
		MaxAuthTries:  5,
	}
	if hasKeyAuth {
		srvCfg.PublicKeyCallback = func(meta xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
			if !checkUser(meta.User()) {
				return nil, fmt.Errorf("ext/ssh: user %q not allowed", meta.User())
			}
			want := key.Marshal()
			for _, ak := range authorizedKeys {
				if bytes.Equal(ak.Marshal(), want) {
					return &xssh.Permissions{
						Extensions: map[string]string{
							"user":        meta.User(),
							"fingerprint": xssh.FingerprintSHA256(key),
						},
					}, nil
				}
			}
			return nil, errors.New("ext/ssh: unauthorized public key")
		}
	}
	if hasPassAuth {
		expectedPass := []byte(cfg.Password)
		srvCfg.PasswordCallback = func(meta xssh.ConnMetadata, password []byte) (*xssh.Permissions, error) {
			if !checkUser(meta.User()) {
				return nil, fmt.Errorf("ext/ssh: user %q not allowed", meta.User())
			}
			if subtle.ConstantTimeCompare(password, expectedPass) != 1 {
				return nil, errors.New("ext/ssh: invalid password")
			}
			return &xssh.Permissions{
				Extensions: map[string]string{"user": meta.User()},
			}, nil
		}
	}

	hostSigner, err := loadOrGenerateHostSigner(baseDir, cfg)
	if err != nil {
		return nil, "", err
	}
	srvCfg.AddHostKey(hostSigner)
	fp := xssh.FingerprintSHA256(hostSigner.PublicKey())
	return srvCfg, fp, nil
}

func loadOrGenerateHostSigner(baseDir string, cfg *model.SSHTransportConfig) (xssh.Signer, error) {
	if pemStr := strings.TrimSpace(cfg.HostKeyPEM); pemStr != "" {
		return parsePrivateKeySigner([]byte(pemStr), cfg.PrivateKeyPass)
	}
	if hp := strings.TrimSpace(cfg.HostKeyPath); hp != "" {
		raw, err := readWorkspaceOrLocalFile(baseDir, hp)
		if err != nil {
			return nil, fmt.Errorf("ext/ssh: read hostKeyPath %q: %w", hp, err)
		}
		return parsePrivateKeySigner(raw, cfg.PrivateKeyPass)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ext/ssh: generate ephemeral ed25519 host key: %w", err)
	}
	signer, err := xssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("ext/ssh: build host key signer: %w", err)
	}
	slog.Info("ssh server generated ephemeral ed25519 host key", "component", "ssh", "fingerprint", xssh.FingerprintSHA256(signer.PublicKey()))
	return signer, nil
}

// generateSSHEd25519Keypair creates an OpenSSH-format Ed25519 private key PEM, authorized_keys
// public key line, and SHA256 fingerprint for /api/v1/tools/keygen.
func generateSSHEd25519Keypair(_ model.KeygenRequest) (*model.KeygenResult, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := xssh.MarshalPrivateKey(priv, "nexxara")
	if err != nil {
		return nil, err
	}
	sshPub, err := xssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	keyPEM := string(pem.EncodeToMemory(block))
	authKey := strings.TrimSpace(string(xssh.MarshalAuthorizedKey(sshPub)))
	return &model.KeygenResult{
		Type:       "ssh_ed25519",
		PrivateKey: keyPEM,
		KeyPEM:     keyPEM,
		PublicKey:  authKey,
		ShortID:    xssh.FingerprintSHA256(sshPub),
	}, nil
}

// dialSSHClient dials an SSH server respecting ctx cancellation and optional MPTCP.
func dialSSHClient(ctx context.Context, addr string, clientCfg *xssh.ClientConfig, mptcp bool) (*xssh.Client, error) {
	nd := &net.Dialer{Timeout: clientCfg.Timeout}
	nd.SetMultipathTCP(mptcp)
	rawConn, err := nd.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	} else if clientCfg.Timeout > 0 {
		_ = rawConn.SetDeadline(time.Now().Add(clientCfg.Timeout))
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})
	c, chans, reqs, err := xssh.NewClientConn(rawConn, addr, clientCfg)
	stopCancel()
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	return xssh.NewClient(c, chans, reqs), nil
}

// runSSHKeepAlive periodically probes an active SSH client connection via keepalive@openssh.com
// and closes it after maxMissed consecutive failures so broken TCP links recover rapidly.
func runSSHKeepAlive(ctx context.Context, client *xssh.Client, interval time.Duration, maxMissed int) {
	if client == nil || interval <= 0 {
		return
	}
	if maxMissed <= 0 {
		maxMissed = defaultSSHKeepAliveMissed
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	missed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			done := make(chan error, 1)
			go func() {
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				done <- err
			}()
			probeTimeout := interval
			if probeTimeout > 10*time.Second {
				probeTimeout = 10 * time.Second
			}
			timer := time.NewTimer(probeTimeout)
			select {
			case err := <-done:
				timer.Stop()
				if err != nil {
					missed++
					if missed >= maxMissed {
						_ = client.Close()
						return
					}
				} else {
					missed = 0
				}
			case <-timer.C:
				missed++
				if missed >= maxMissed {
					_ = client.Close()
					return
				}
			case <-ctx.Done():
				timer.Stop()
				return
			}
		}
	}
}

// sshChannelConn adapts an xssh.Channel into a net.Conn with CloseWrite half-close support.
type sshChannelConn struct {
	ch     xssh.Channel
	local  net.Addr
	remote net.Addr
	once   sync.Once
}

func newSSHChannelConn(ch xssh.Channel, local, remote net.Addr) *sshChannelConn {
	return &sshChannelConn{ch: ch, local: local, remote: remote}
}

func (c *sshChannelConn) Read(p []byte) (int, error)  { return c.ch.Read(p) }
func (c *sshChannelConn) Write(p []byte) (int, error) { return c.ch.Write(p) }
func (c *sshChannelConn) CloseWrite() error           { return c.ch.CloseWrite() }
func (c *sshChannelConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.ch.Close()
	})
	return err
}
func (c *sshChannelConn) LocalAddr() net.Addr              { return c.local }
func (c *sshChannelConn) RemoteAddr() net.Addr             { return c.remote }
func (c *sshChannelConn) SetDeadline(time.Time) error      { return nil }
func (c *sshChannelConn) SetReadDeadline(time.Time) error  { return nil }
func (c *sshChannelConn) SetWriteDeadline(time.Time) error { return nil }

type staticAddr struct {
	network string
	value   string
}

func (a staticAddr) Network() string { return a.network }
func (a staticAddr) String() string  { return a.value }

// normalizeDirectTCPIPAddr converts either a real host:port or a logical Nexxara endpoint key
// (e.g. "egress:hk" or "svc-a") into a valid host:port suitable for RFC 4254 direct-tcpip.
func normalizeDirectTCPIPAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "nexxara.local:1"
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		if pn, perr := strconv.Atoi(pStr); perr == nil && pn > 0 && pn <= 65535 {
			return net.JoinHostPort(h, strconv.Itoa(pn))
		}
	}
	return net.JoinHostPort(s, "1")
}

// endpointChanListener is a lightweight virtual net.Listener fed by SSH channel dispatchers.
type endpointChanListener struct {
	addr    net.Addr
	ch      chan net.Conn
	closeCh chan struct{}
	once    sync.Once
	onClose func()
}

func newEndpointChanListener(addr net.Addr, onClose func()) *endpointChanListener {
	return &endpointChanListener{
		addr:    addr,
		ch:      make(chan net.Conn, 64),
		closeCh: make(chan struct{}),
		onClose: onClose,
	}
}

func (l *endpointChanListener) enqueue(conn net.Conn) bool {
	select {
	case <-l.closeCh:
		return false
	default:
	}
	select {
	case l.ch <- conn:
		return true
	case <-l.closeCh:
		return false
	}
}

func (l *endpointChanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *endpointChanListener) Close() error {
	l.once.Do(func() {
		close(l.closeCh)
		if l.onClose != nil {
			l.onClose()
		}
		for {
			select {
			case c := <-l.ch:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return nil
}

func (l *endpointChanListener) Addr() net.Addr { return l.addr }

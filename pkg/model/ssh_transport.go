package model

import (
	"fmt"
	"strings"
)

// SSHTransportConfig configures an optional SSH data-plane transport backend
// (ssh_forward, ssh_reverse_server, or ssh_reverse_client) registered by pkg/ext/ssh.
type SSHTransportConfig struct {
	// Addr is the remote SSH server host:port (for ssh_forward client / ssh_reverse_client)
	// or the local SSH bind host:port (when ListenAddr is omitted on server backends).
	Addr string `json:"addr,omitempty" yaml:"addr,omitempty" toml:"addr,omitempty"`
	// ListenAddr explicitly sets the local bind host:port for embedded forwarding-only SSH servers
	// (used by ssh_forward ListenStream and ssh_reverse_server). Defaults to Addr if omitted.
	ListenAddr string `json:"listenAddr,omitempty" yaml:"listenAddr,omitempty" toml:"listenAddr,omitempty"`
	// Target is the default direct-tcpip destination host:port when DialOptions.Target is empty,
	// or the default reverse endpoint key on ssh_reverse_server.
	Target string `json:"target,omitempty" yaml:"target,omitempty" toml:"target,omitempty"`
	// RemoteBind is the remote tcpip-forward bind address requested by ssh_reverse_client
	// (e.g. "127.0.0.1:0", "127.0.0.1:8080", or a logical endpoint key).
	RemoteBind string `json:"remoteBind,omitempty" yaml:"remoteBind,omitempty" toml:"remoteBind,omitempty"`

	// Client authentication & host key verification.
	Username            string `json:"username,omitempty" yaml:"username,omitempty" toml:"username,omitempty"`
	Password            string `json:"password,omitempty" yaml:"password,omitempty" toml:"password,omitempty"`
	PrivateKeyPath      string `json:"privateKeyPath,omitempty" yaml:"privateKeyPath,omitempty" toml:"privateKeyPath,omitempty"`
	PrivateKeyPEM       string `json:"privateKeyPem,omitempty" yaml:"privateKeyPem,omitempty" toml:"privateKeyPem,omitempty"`
	PrivateKeyPass      string `json:"privateKeyPassphrase,omitempty" yaml:"privateKeyPassphrase,omitempty" toml:"privateKeyPassphrase,omitempty"`
	HostKeyFingerprint  string `json:"hostKeyFingerprint,omitempty" yaml:"hostKeyFingerprint,omitempty" toml:"hostKeyFingerprint,omitempty"`
	KnownHostsPath      string `json:"knownHostsPath,omitempty" yaml:"knownHostsPath,omitempty" toml:"knownHostsPath,omitempty"`
	InsecureSkipHostKey bool   `json:"insecureSkipHostKey,omitempty" yaml:"insecureSkipHostKey,omitempty" toml:"insecureSkipHostKey,omitempty"`

	// Embedded forwarding-only SSH server settings (shell/exec channels are strictly rejected).
	HostKeyPath        string   `json:"hostKeyPath,omitempty" yaml:"hostKeyPath,omitempty" toml:"hostKeyPath,omitempty"`
	HostKeyPEM         string   `json:"hostKeyPem,omitempty" yaml:"hostKeyPem,omitempty" toml:"hostKeyPem,omitempty"`
	AuthorizedKeys     []string `json:"authorizedKeys,omitempty" yaml:"authorizedKeys,omitempty" toml:"authorizedKeys,omitempty"`
	AuthorizedKeysPath string   `json:"authorizedKeysPath,omitempty" yaml:"authorizedKeysPath,omitempty" toml:"authorizedKeysPath,omitempty"`
	AllowedUsers       []string `json:"allowedUsers,omitempty" yaml:"allowedUsers,omitempty" toml:"allowedUsers,omitempty"`

	// Connection reliability & transport tuning.
	DialTimeoutSec     int  `json:"dialTimeoutSec,omitempty" yaml:"dialTimeoutSec,omitempty" toml:"dialTimeoutSec,omitempty"`
	KeepAliveSec       int  `json:"keepAliveSec,omitempty" yaml:"keepAliveSec,omitempty" toml:"keepAliveSec,omitempty"`
	KeepAliveMaxMissed int  `json:"keepAliveMaxMissed,omitempty" yaml:"keepAliveMaxMissed,omitempty" toml:"keepAliveMaxMissed,omitempty"`
	MPTCP              bool `json:"mptcp,omitempty" yaml:"mptcp,omitempty" toml:"mptcp,omitempty"`
}

// Validate checks structural validity of SSHTransportConfig for the given transport type.
func (c *SSHTransportConfig) Validate(kind string) error {
	if c == nil {
		return fmt.Errorf("ssh config block is required for transport type %q", kind)
	}
	if c.DialTimeoutSec < 0 || c.KeepAliveSec < 0 || c.KeepAliveMaxMissed < 0 {
		return fmt.Errorf("ssh timing options must be >= 0")
	}
	k := strings.ToLower(strings.TrimSpace(kind))
	hasAddr := strings.TrimSpace(c.Addr) != ""
	hasListen := strings.TrimSpace(c.ListenAddr) != ""
	hasServerAuth := strings.TrimSpace(c.Password) != "" || len(c.AuthorizedKeys) > 0 || strings.TrimSpace(c.AuthorizedKeysPath) != ""
	hasClientAuth := strings.TrimSpace(c.Password) != "" || strings.TrimSpace(c.PrivateKeyPath) != "" || strings.TrimSpace(c.PrivateKeyPEM) != ""

	switch k {
	case "ssh_forward":
		if !hasAddr && !hasListen {
			return fmt.Errorf("ssh_forward requires ssh.addr (client) or ssh.listenAddr (server)")
		}
		if hasListen && !hasServerAuth {
			return fmt.Errorf("ssh_forward server requires authorizedKeys, authorizedKeysPath, or password")
		}
		if hasAddr && !hasListen && !hasClientAuth && !hasServerAuth {
			return fmt.Errorf("ssh_forward requires client auth (privateKey/password) or server auth (authorizedKeys/password)")
		}
	case "ssh_reverse_server":
		if !hasListen && !hasAddr {
			return fmt.Errorf("ssh_reverse_server requires ssh.listenAddr (or ssh.addr)")
		}
		if !hasServerAuth {
			return fmt.Errorf("ssh_reverse_server requires authorizedKeys, authorizedKeysPath, or password")
		}
	case "ssh_reverse_client":
		if !hasAddr {
			return fmt.Errorf("ssh_reverse_client requires ssh.addr")
		}
		if !hasClientAuth {
			return fmt.Errorf("ssh_reverse_client requires privateKeyPath, privateKeyPem, or password")
		}
	default:
		return fmt.Errorf("unsupported ssh transport type %q", kind)
	}
	return nil
}

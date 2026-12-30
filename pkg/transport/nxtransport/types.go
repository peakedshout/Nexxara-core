package nxtransport

import (
	"context"
	"net"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// ProtocolName is the transport protocol name registered into Xray-core.
const ProtocolName = "nexxara"

// Mode selects how the underlying nexxara transport establishes paths.
type Mode string

const (
	ModeAuto         Mode = ""
	ModeDirect       Mode = "direct"
	ModeP2P          Mode = "p2p"
	ModeRelay        Mode = "relay"
	ModeP2POnly      Mode = "p2p_only"
	ModeHybrid       Mode = "hybrid"
	ModeRelayOnly    Mode = "relay_only"
	ModeNxRPC        Mode = "nxrpc"
	ModeNxRPCReverse Mode = "nxrpc_reverse"
	ModeSSH          Mode = "ssh"
	ModeSSHReverse   Mode = "ssh_reverse"
)

// StreamConn represents an encrypted, multiplexed logical stream compatible with net.Conn.
type StreamConn interface {
	net.Conn
	PathType() string
}

// CloseWriter is implemented by stream connections supporting TCP-style half-close.
type CloseWriter interface {
	CloseWrite() error
}

// DialOptions describes parameters passed by Xray or callers when opening a stream.
type DialOptions struct {
	InstanceID      string
	EndpointKey     string
	Target          string
	Mode            Mode
	Backend         string
	TransportPolicy *model.ClusterTransportPolicy
	Metadata        map[string]string
}

// ListenOptions describes parameters passed by Xray when registering an inbound listener.
type ListenOptions struct {
	InstanceID      string
	EndpointKey     string
	Backend         string
	TransportPolicy *model.ClusterTransportPolicy
	Metadata        map[string]string
}

// Transport is the Xray-agnostic transport engine interface backed by either
// the tri-mode P2P/Hybrid/Relay tunnel manager or the optimized nxrpc backend.
type Transport interface {
	DialStream(ctx context.Context, opts DialOptions) (StreamConn, error)
	ListenStream(ctx context.Context, opts ListenOptions) (net.Listener, error)
	Close() error
}

// StatusSnapshot exposes diagnostic transport state for control-plane views.
type StatusSnapshot struct {
	Backend    string            `json:"backend" yaml:"backend" toml:"backend"`
	ActivePath string            `json:"activePath,omitempty" yaml:"activePath,omitempty" toml:"activePath,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty" toml:"metadata,omitempty"`
}

// StreamPathMeta describes the resolved data-plane path for observability without coupling extensions.
type StreamPathMeta struct {
	PathType      string `json:"pathType,omitempty"`      // "direct" | "p2p" | "relay"
	PathTransport string `json:"pathTransport,omitempty"` // "quic" | "tcp"
	PeerAddr      string `json:"peerAddr,omitempty"`      // underlying connection remote host:port
	RemotePeerID  string `json:"remotePeerId,omitempty"`
	RelayPeerID   string `json:"relayPeerId,omitempty"`
}

// StreamMetaProvider is optionally implemented by StreamConn wrappers carrying path/peer metadata.
type StreamMetaProvider interface {
	StreamMeta() StreamPathMeta
}

// WrapConn adapts any net.Conn into a StreamConn while preserving CloseWrite if present.
func WrapConn(conn net.Conn, pathType string) StreamConn {
	return WrapConnWithMeta(conn, StreamPathMeta{PathType: pathType})
}

// WrapConnWithMeta adapts any net.Conn into a StreamConn carrying explicit path/peer metadata.
func WrapConnWithMeta(conn net.Conn, meta StreamPathMeta) StreamConn {
	if sc, ok := conn.(StreamConn); ok && meta.RemotePeerID == "" && meta.RelayPeerID == "" && meta.PathTransport == "" && meta.PeerAddr == "" {
		return sc
	}
	if cw, ok := conn.(CloseWriter); ok {
		return &halfCloseStreamConn{
			Conn: conn,
			cw:   cw,
			meta: meta,
		}
	}
	return &basicStreamConn{
		Conn: conn,
		meta: meta,
	}
}

type basicStreamConn struct {
	net.Conn
	meta StreamPathMeta
}

func (c *basicStreamConn) PathType() string           { return c.meta.PathType }
func (c *basicStreamConn) StreamMeta() StreamPathMeta { return c.meta }

type halfCloseStreamConn struct {
	net.Conn
	cw   CloseWriter
	meta StreamPathMeta
}

func (c *halfCloseStreamConn) PathType() string           { return c.meta.PathType }
func (c *halfCloseStreamConn) StreamMeta() StreamPathMeta { return c.meta }

func (c *halfCloseStreamConn) CloseWrite() error {
	return c.cw.CloseWrite()
}

package xrayadapter

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/types/known/structpb"

	// Side-effect imports register full upstream Xray-core features, proxies, and transports
	// while keeping github.com/xtls/xray-core strictly isolated inside pkg/dataplane/xrayadapter.
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/dns/fakedns"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/observatory"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/reverse"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/app/stats"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/dns"
	_ "github.com/xtls/xray-core/proxy/dokodemo"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/proxy/loopback"
	_ "github.com/xtls/xray-core/proxy/shadowsocks"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/inbound"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	_ "github.com/xtls/xray-core/proxy/wireguard"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/headers/http"
	_ "github.com/xtls/xray-core/transport/internet/headers/noop"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/kcp"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	_ "github.com/xtls/xray-core/transport/internet/websocket"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// ProtocolName is the transport protocol name registered into Xray-core.
const ProtocolName = nxtransport.ProtocolName

var (
	registerOnce sync.Once
	registerErr  error
)

// EnsureTransportRegistered registers the "nexxara" transport config creator,
// dialer, and listener into Xray-core exactly once per process.
func EnsureTransportRegistered() error {
	EnsureGlobalLogBridge()
	registerOnce.Do(func() {
		if err := internet.RegisterProtocolConfigCreator(ProtocolName, func() interface{} {
			return &structpb.Struct{}
		}); err != nil {
			registerErr = fmt.Errorf("register protocol config creator: %w", err)
			return
		}
		if err := internet.RegisterTransportDialer(ProtocolName, nexxaraDial); err != nil {
			registerErr = fmt.Errorf("register transport dialer: %w", err)
			return
		}
		if err := internet.RegisterTransportListener(ProtocolName, nexxaraListen); err != nil {
			registerErr = fmt.Errorf("register transport listener: %w", err)
			return
		}
	})
	return registerErr
}

func nexxaraDial(ctx context.Context, dest xnet.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	opts := extractDialOptions(dest, streamSettings)
	conn, err := nxtransport.DefaultRegistry().DialStream(ctx, opts)
	if err != nil {
		return nil, err
	}
	meta := extractStreamMeta(conn)
	wrapped := wrapXrayConn(conn)
	if entry := dispatchedSessionFromContext(ctx); entry != nil && entry.transportBound.CompareAndSwap(false, true) {
		if bound := globalSessionTracker.bindTransportConn(entry, wrapped, opts.Target, meta); bound != nil {
			return bound, nil
		}
	}
	return globalSessionTracker.trackConn(wrapped, opts.InstanceID, opts.Target, dest.NetAddr(), meta), nil
}

func nexxaraListen(ctx context.Context, _ xnet.Address, _ xnet.Port, streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	opts := extractListenOptions(streamSettings)
	ln, err := nxtransport.DefaultRegistry().ListenStream(ctx, opts)
	if err != nil {
		return nil, err
	}
	wrapped := &nexxaraListener{
		ln:         ln,
		instanceID: opts.InstanceID,
		endpoint:   opts.EndpointKey,
		done:       make(chan struct{}),
	}
	go wrapped.acceptLoop(handler)
	return wrapped, nil
}

type nexxaraListener struct {
	ln         net.Listener
	instanceID string
	endpoint   string
	done       chan struct{}
	closeOnce  sync.Once
}

func (l *nexxaraListener) acceptLoop(handler internet.ConnHandler) {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			select {
			case <-l.done:
				return
			default:
				return
			}
		}
		meta := extractStreamMeta(conn)
		tracked := globalSessionTracker.trackConn(wrapXrayConn(conn), l.instanceID, meta.RemotePeerID, l.endpoint, meta)
		handler(tracked)
	}
}

func extractStreamMeta(conn net.Conn) nxtransport.StreamPathMeta {
	var meta nxtransport.StreamPathMeta
	if mp, ok := conn.(nxtransport.StreamMetaProvider); ok {
		meta = mp.StreamMeta()
	} else if sc, ok := conn.(nxtransport.StreamConn); ok {
		meta = nxtransport.StreamPathMeta{PathType: sc.PathType()}
	}
	if meta.PeerAddr == "" && conn != nil && conn.RemoteAddr() != nil {
		if addr := conn.RemoteAddr().String(); addr != "" && addr != "127.0.0.1:1" {
			meta.PeerAddr = addr
		}
	}
	return meta
}

func (l *nexxaraListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		err = l.ln.Close()
	})
	return err
}

func (l *nexxaraListener) Addr() net.Addr {
	return normalizeXrayAddr(l.ln.Addr())
}

var fallbackXrayAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}

// normalizeXrayAddr guarantees addresses returned to Xray-core are concrete
// *net.TCPAddr, *net.UDPAddr, or *net.UnixAddr, because Xray's DestinationFromAddr
// panics on custom net.Addr implementations.
func normalizeXrayAddr(addr net.Addr) net.Addr {
	switch addr.(type) {
	case *net.TCPAddr, *net.UDPAddr, *net.UnixAddr:
		return addr
	default:
		return fallbackXrayAddr
	}
}

// wrapXrayConn adapts a net.Conn to Xray stat.Connection with normalized addresses
// while preserving CloseWrite half-close support when available.
func wrapXrayConn(conn net.Conn) stat.Connection {
	base := xrayConn{
		Conn:  conn,
		laddr: normalizeXrayAddr(conn.LocalAddr()),
		raddr: normalizeXrayAddr(conn.RemoteAddr()),
	}
	if cw, ok := conn.(nxtransport.CloseWriter); ok {
		return &xrayHalfCloseConn{
			xrayConn: base,
			cw:       cw,
		}
	}
	return &base
}

type xrayConn struct {
	net.Conn
	laddr net.Addr
	raddr net.Addr
}

func (c *xrayConn) LocalAddr() net.Addr  { return c.laddr }
func (c *xrayConn) RemoteAddr() net.Addr { return c.raddr }

type xrayHalfCloseConn struct {
	xrayConn
	cw nxtransport.CloseWriter
}

func (c *xrayHalfCloseConn) CloseWrite() error {
	return c.cw.CloseWrite()
}

// buildNexxaraStreamConfig encodes NexxaraTransportSpec into an Xray StreamConfig
// using standard protobuf Struct so no custom proto codegen is needed.
func buildNexxaraStreamConfig(instanceID string, spec *NexxaraTransportSpec) (*internet.StreamConfig, error) {
	fields := map[string]any{
		"instance": instanceID,
	}
	if spec != nil {
		if spec.EndpointKey != "" {
			fields["endpoint"] = spec.EndpointKey
		}
		if spec.Target != "" {
			fields["target"] = spec.Target
		}
		if spec.Mode != "" {
			fields["mode"] = string(spec.Mode)
		}
		if spec.Backend != "" {
			fields["backend"] = spec.Backend
		}
		if spec.Selector != "" {
			fields["selector"] = spec.Selector
		}
		if spec.Shortcut != nil {
			fields["shortcut"] = *spec.Shortcut
		}
		if spec.TransportPolicy != nil && !spec.TransportPolicy.IsZero() {
			tpFields := map[string]any{}
			if spec.TransportPolicy.Direct != "" {
				tpFields["direct"] = string(spec.TransportPolicy.Direct)
			}
			if spec.TransportPolicy.P2P != "" {
				tpFields["p2p"] = string(spec.TransportPolicy.P2P)
			}
			if spec.TransportPolicy.Relay != "" {
				tpFields["relay"] = string(spec.TransportPolicy.Relay)
			}
			fields["transportPolicy"] = tpFields
		}
	}
	st, err := structpb.NewStruct(fields)
	if err != nil {
		return nil, fmt.Errorf("encode nexxara transport settings: %w", err)
	}
	return &internet.StreamConfig{
		ProtocolName: ProtocolName,
		TransportSettings: []*internet.TransportConfig{
			{
				ProtocolName: ProtocolName,
				Settings:     serial.ToTypedMessage(st),
			},
		},
	}, nil
}

func extractDialOptions(dest xnet.Destination, streamSettings *internet.MemoryStreamConfig) nxtransport.DialOptions {
	var opts nxtransport.DialOptions
	if streamSettings != nil {
		if st, ok := streamSettings.ProtocolSettings.(*structpb.Struct); ok && st != nil {
			fields := st.GetFields()
			opts.InstanceID = structStringField(fields, "instance")
			opts.EndpointKey = structStringField(fields, "endpoint")
			opts.Target = structStringField(fields, "target")
			opts.Mode = nxtransport.Mode(structStringField(fields, "mode"))
			opts.Backend = structStringField(fields, "backend")
			opts.TransportPolicy = structTransportPolicyField(fields, "transportPolicy")
			var md map[string]string
			if opts.EndpointKey != "" && (opts.Backend != "" || isLogicalExportEndpoint(opts.EndpointKey)) {
				md = make(map[string]string, 2)
				md["targetEndpoint"] = opts.EndpointKey
			}
			if sel := structStringField(fields, "selector"); sel != "" {
				if md == nil {
					md = make(map[string]string, 2)
				}
				md["selector"] = sel
			}
			if v, ok := fields["shortcut"]; ok && v != nil {
				if bv, ok := v.GetKind().(*structpb.Value_BoolValue); ok && !bv.BoolValue {
					if md == nil {
						md = make(map[string]string, 1)
					}
					md["shortcut"] = "false"
				}
			}
			if len(md) > 0 {
				opts.Metadata = md
			}
		}
	}
	if opts.Target == "" && dest.Address != nil && dest.Address.Family().IsDomain() {
		opts.Target = dest.Address.Domain()
	}
	return opts
}

func extractListenOptions(streamSettings *internet.MemoryStreamConfig) nxtransport.ListenOptions {
	var opts nxtransport.ListenOptions
	if streamSettings != nil {
		if st, ok := streamSettings.ProtocolSettings.(*structpb.Struct); ok && st != nil {
			fields := st.GetFields()
			opts.InstanceID = structStringField(fields, "instance")
			opts.EndpointKey = structStringField(fields, "endpoint")
			opts.Backend = structStringField(fields, "backend")
			opts.TransportPolicy = structTransportPolicyField(fields, "transportPolicy")
			if opts.EndpointKey != "" && (opts.Backend != "" || isLogicalExportEndpoint(opts.EndpointKey)) {
				opts.Metadata = map[string]string{
					"serviceEndpoint": opts.EndpointKey,
				}
			}
		}
	}
	return opts
}

func isLogicalExportEndpoint(ep string) bool {
	return strings.HasPrefix(ep, "egress:") || strings.HasPrefix(ep, "service:")
}

func structTransportPolicyField(fields map[string]*structpb.Value, key string) *model.ClusterTransportPolicy {
	v, ok := fields[key]
	if !ok || v == nil {
		return nil
	}
	st := v.GetStructValue()
	if st == nil {
		return nil
	}
	f := st.GetFields()
	tp := &model.ClusterTransportPolicy{
		Direct: model.ClusterTransportRule(structStringField(f, "direct")),
		P2P:    model.ClusterTransportRule(structStringField(f, "p2p")),
		Relay:  model.ClusterTransportRule(structStringField(f, "relay")),
	}
	norm, err := tp.Normalize()
	if err != nil {
		return nil
	}
	return norm
}

func structStringField(fields map[string]*structpb.Value, key string) string {
	v, ok := fields[key]
	if !ok || v == nil {
		return ""
	}
	return v.GetStringValue()
}

func stringField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

package model

// Canonical Nexxara-core default listen addresses and ports anchored at 5202
// (2025 reversed, marking the year the project was first drafted).
//
// Host binding convention:
//   - Local management & proxy entrypoints default to 127.0.0.1:<port> (loopback-safe).
//   - Cross-node cluster & transport services default to 0.0.0.0:<port> (contiguous firewall range).
const (
	// DefaultAPIListenAddr is the default Management HTTP/REST/SSE API & Prometheus /metrics listen address.
	DefaultAPIListenAddr = "127.0.0.1:5202"

	// DefaultClusterListenAddr is the default Cluster unified ALPN (TLS 1.3 / QUIC) listen address.
	DefaultClusterListenAddr = "0.0.0.0:5203"

	// DefaultNxRPCDemoAddr is the default nxrpc transport port used in starter templates.
	DefaultNxRPCDemoAddr = "0.0.0.0:5207"

	// DefaultProxySocksPort is the default local SOCKS5 inbound port used in starter templates.
	DefaultProxySocksPort = 5208

	// DefaultProxyHTTPPort is the default local HTTP inbound port used in starter templates.
	DefaultProxyHTTPPort = 5209
)

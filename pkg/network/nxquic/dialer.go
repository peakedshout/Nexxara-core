package nxquic

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/quic-go/quic-go"
)

var _defaultDialer = NewDialer(nil, nil)

func Dial(network string, addr string) (conn net.Conn, err error) {
	return _defaultDialer.Dial(network, addr)
}

func DialContext(ctx context.Context, network string, addr string) (conn net.Conn, err error) {
	return _defaultDialer.DialContext(ctx, network, addr)
}

func NewDialer(c net.PacketConn, tlsCfg *tls.Config) *QuicDialer {
	return &QuicDialer{
		c:      c,
		tlsCfg: tlsCfg,
	}
}

const XQuicPreHandShake = "XQuicPreHandShake"

type QuicDialer struct {
	c      net.PacketConn
	tlsCfg *tls.Config
}

func (qd *QuicDialer) Dial(network string, addr string) (conn net.Conn, err error) {
	return qd.DialContext(context.Background(), network, addr)
}

func (qd *QuicDialer) DialContext(ctx context.Context, network string, addr string) (conn net.Conn, err error) {
	tlsCfg, err := resolveQuicTLSConfig(qd.tlsCfg)
	if err != nil {
		return nil, err
	}
	var connection *quic.Conn
	if qd.c == nil {
		connection, err = quic.DialAddr(ctx, addr, tlsCfg, nil)
		if err != nil {
			return
		}
	} else {
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return nil, err
		}
		connection, err = quic.Dial(ctx, qd.c, udpAddr, tlsCfg, nil)
		if err != nil {
			return nil, err
		}
	}
	conn = NewConn(true, connection)
	value := ctx.Value(XQuicPreHandShake)
	if value != nil {
		err = conn.SetWriteDeadline(time.Time{})
		if err != nil {
			return nil, err
		}
	}
	return conn, nil
}

func NewQuicTransportDialer(tr *quic.Transport, tlsCfg *tls.Config) *QuicTransportDialer {
	return &QuicTransportDialer{
		tr:     tr,
		tlsCfg: tlsCfg,
	}
}

type QuicTransportDialer struct {
	tr     *quic.Transport
	tlsCfg *tls.Config
}

func (qtdr *QuicTransportDialer) Dial(network string, addr string) (net.Conn, error) {
	return qtdr.DialContext(context.Background(), network, addr)
}

func (qtdr *QuicTransportDialer) DialContext(ctx context.Context, network string, addr string) (net.Conn, error) {
	tlsCfg, err := resolveQuicTLSConfig(qtdr.tlsCfg)
	if err != nil {
		return nil, err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	connection, err := qtdr.tr.Dial(ctx, udpAddr, tlsCfg, nil)
	if err != nil {
		return nil, err
	}
	conn := NewConn(true, connection)
	value := ctx.Value(XQuicPreHandShake)
	if value != nil {
		err = conn.SetWriteDeadline(time.Time{})
		if err != nil {
			return nil, err
		}
	}
	return conn, nil
}

func (qtdr *QuicTransportDialer) Close() error {
	return qtdr.tr.Close()
}

func (qtdr *QuicTransportDialer) Transport() *quic.Transport {
	return qtdr.tr
}

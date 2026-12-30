package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

type compiledClusterInboundSpec struct {
	tag             string
	endpoint        string
	allowTCP        bool
	allowUDP        bool
	defaultOutbound string
	idleTimeout     time.Duration
}

func (e *proxyEngine) startClusterInbound(idx int, cfg model.ProxyInboundConfig) error {
	nets, err := model.EffectiveProxyNetworks(cfg.Networks)
	if err != nil {
		return err
	}
	allowTCP, allowUDP := false, false
	for _, nw := range nets {
		if nw == "tcp" {
			allowTCP = true
		}
		if nw == "udp" {
			allowUDP = true
		}
	}
	tag := strings.TrimSpace(cfg.Tag)
	if tag == "" {
		tag = fmt.Sprintf("inbound-%d", idx)
	}
	ep := strings.TrimSpace(cfg.Endpoint)
	idle := defaultUDPIdleTimeout
	if cfg.IdleTimeoutSec > 0 {
		idle = time.Duration(cfg.IdleTimeoutSec) * time.Second
	}
	spec := &compiledClusterInboundSpec{
		tag:             tag,
		endpoint:        ep,
		allowTCP:        allowTCP,
		allowUDP:        allowUDP,
		defaultOutbound: strings.TrimSpace(cfg.DefaultOutbound),
		idleTimeout:     idle,
	}

	opts := nxtransport.ListenOptions{
		InstanceID:      e.instanceID,
		EndpointKey:     ep,
		Backend:         e.resolveBackendKey(cfg.Backend),
		TransportPolicy: cfg.TransportPolicy.Clone(),
		Metadata: map[string]string{
			"serviceEndpoint": ep,
		},
	}
	ln, err := nxtransport.DefaultRegistry().ListenStream(e.ctx, opts)
	if err != nil {
		return fmt.Errorf("ext/proxy: listen inbound %q (%s): %w", tag, ep, err)
	}
	e.addCloser(ln)

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			stream, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			e.wg.Add(1)
			go func(st net.Conn) {
				defer e.wg.Done()
				e.handleClusterInboundStream(spec, st)
			}(stream)
		}
	}()
	return nil
}

func (e *proxyEngine) handleClusterInboundStream(spec *compiledClusterInboundSpec, stream net.Conn) {
	defer func() { _ = stream.Close() }()
	stopClose := context.AfterFunc(e.ctx, func() {
		_ = stream.Close()
	})
	defer stopClose()

	_ = stream.SetReadDeadline(time.Now().Add(defaultProxyDialWait))
	cmd, dst, err := readProxyWireRequest(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	netName := "tcp"
	if cmd == proxyCmdUDP {
		netName = "udp"
	}
	obTag := e.router.selectOutboundContext(e.ctx, routeContext{
		Inbound: spec.tag,
		Network: netName,
		Host:    dst.Host,
		RawHost: dst.Host,
		Port:    dst.Port,
	}, spec.defaultOutbound)
	ob := e.lookupOutbound(obTag)
	if ob == nil || ob.protocol == "block" || !ob.allowHost(dst.Host) {
		globalProxyMetrics.reqBlock.Add(1)
		if cmd == proxyCmdUDP {
			globalProxyMetrics.exportUDPForbid.Add(1)
		} else {
			globalProxyMetrics.exportTCPForbid.Add(1)
		}
		_ = writeProxyWireStatus(stream, proxyStatusForbidden)
		return
	}

	meta := extractStreamMeta(stream)
	peerID := meta.RemotePeerID

	switch cmd {
	case proxyCmdTCP:
		if !spec.allowTCP {
			globalProxyMetrics.exportTCPForbid.Add(1)
			_ = writeProxyWireStatus(stream, proxyStatusForbidden)
			return
		}
		dCtx, cancel := context.WithTimeout(e.ctx, ob.dialTimeout)
		dstConn, _, derr := e.dialOutboundTCP(dCtx, ob, dst)
		cancel()
		if derr != nil {
			status := proxyStatusUnreachable
			if errors.Is(derr, errProxyBlocked) || strings.Contains(derr.Error(), "private IP policy") {
				status = proxyStatusForbidden
				globalProxyMetrics.exportTCPForbid.Add(1)
			} else {
				globalProxyMetrics.exportTCPErr.Add(1)
			}
			_ = writeProxyWireStatus(stream, status)
			if l := logger.GetLogger(e.ctx); l != nil {
				l.Warn("proxy cluster inbound tcp dial failed", "instanceId", e.instanceID, "inbound", spec.tag, "endpoint", spec.endpoint, "outbound", ob.tag, "dst", dst.String(), "err", derr)
			}
			return
		}
		defer func() { _ = dstConn.Close() }()
		if err := writeProxyWireStatus(stream, proxyStatusOK); err != nil {
			return
		}
		globalProxyMetrics.exportTCPOK.Add(1)

		sess := e.trackSession(model.LocalSessionRecord{
			Network:       "tcp",
			SrcAddr:       meta.PeerAddr,
			DstAddr:       dst.String(),
			InboundTag:    spec.tag,
			OutboundTag:   ob.tag,
			PeerID:        peerID,
			PathType:      meta.PathType,
			PathTransport: meta.PathTransport,
			PeerAddr:      meta.PeerAddr,
			RemotePeerID:  meta.RemotePeerID,
			RelayPeerID:   meta.RelayPeerID,
		})
		defer e.finishSession(sess)
		e.pipeTCP(stream, dstConn, sess)

	case proxyCmdUDP:
		if !spec.allowUDP {
			globalProxyMetrics.exportUDPForbid.Add(1)
			_ = writeProxyWireStatus(stream, proxyStatusForbidden)
			return
		}
		dCtx, cancel := context.WithTimeout(e.ctx, ob.dialTimeout)
		dstConn, framed, _, derr := e.dialOutboundUDP(dCtx, ob, dst)
		cancel()
		if derr != nil {
			status := proxyStatusUnreachable
			if errors.Is(derr, errProxyBlocked) || strings.Contains(derr.Error(), "private IP policy") {
				status = proxyStatusForbidden
				globalProxyMetrics.exportUDPForbid.Add(1)
			} else {
				globalProxyMetrics.exportUDPErr.Add(1)
			}
			_ = writeProxyWireStatus(stream, status)
			if l := logger.GetLogger(e.ctx); l != nil {
				l.Warn("proxy cluster inbound udp dial failed", "instanceId", e.instanceID, "inbound", spec.tag, "endpoint", spec.endpoint, "outbound", ob.tag, "dst", dst.String(), "err", derr)
			}
			return
		}
		defer func() { _ = dstConn.Close() }()
		if err := writeProxyWireStatus(stream, proxyStatusOK); err != nil {
			return
		}
		globalProxyMetrics.exportUDPOK.Add(1)

		sess := e.trackSession(model.LocalSessionRecord{
			Network:       "udp",
			SrcAddr:       meta.PeerAddr,
			DstAddr:       dst.String(),
			InboundTag:    spec.tag,
			OutboundTag:   ob.tag,
			PeerID:        peerID,
			PathType:      meta.PathType,
			PathTransport: meta.PathTransport,
			PeerAddr:      meta.PeerAddr,
			RemotePeerID:  meta.RemotePeerID,
			RelayPeerID:   meta.RelayPeerID,
		})
		defer e.finishSession(sess)
		if framed {
			e.pipeTCP(stream, dstConn, sess)
		} else {
			e.pipeUDPExport(dstConn, stream, spec.idleTimeout, sess)
		}
	}
}

const tcpSpliceChunkBytes = 128 << 10

func spliceTCPChunks(dst, src *net.TCPConn, onBytes func(uint64)) error {
	var lr io.LimitedReader
	lr.R = src
	for {
		lr.N = tcpSpliceChunkBytes
		nw, err := dst.ReadFrom(&lr)
		if nw > 0 {
			onBytes(uint64(nw))
		}
		if err != nil {
			return err
		}
		if lr.N > 0 {
			return nil
		}
	}
}

func (e *proxyEngine) pipeTCP(inConn, outConn net.Conn, sess *activeProxySession) {
	stopShutdown := context.AfterFunc(e.ctx, func() {
		_ = inConn.Close()
		_ = outConn.Close()
	})
	defer stopShutdown()

	// Fast path for direct TCP-to-TCP forwarding: flush any tiny sniffed prefix, then splice
	// in bounded chunks via *net.TCPConn.ReadFrom(&io.LimitedReader) so Linux uses zero-copy
	// kernel splice(2) with zero user-space buffers while still updating live speed counters.
	if rawIn, prefix, ok := unwrapTCPConn(inConn); ok {
		if rawOut, ok2 := outConn.(*net.TCPConn); ok2 {
			if len(prefix) > 0 {
				nw, werr := rawOut.Write(prefix)
				if nw > 0 {
					u := uint64(nw)
					sess.txBytes.Add(u)
					e.inMonitor.AddCount(u, 0)
					e.outMonitor.AddCount(0, u)
				}
				if werr != nil {
					return
				}
			}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				err := spliceTCPChunks(rawOut, rawIn, func(u uint64) {
					sess.txBytes.Add(u)
					e.inMonitor.AddCount(u, 0)
					e.outMonitor.AddCount(0, u)
				})
				if err != nil {
					_ = rawIn.Close()
					_ = rawOut.Close()
					return
				}
				_ = rawOut.CloseWrite()
			}()
			go func() {
				defer wg.Done()
				err := spliceTCPChunks(rawIn, rawOut, func(u uint64) {
					sess.rxBytes.Add(u)
					e.outMonitor.AddCount(u, 0)
					e.inMonitor.AddCount(0, u)
				})
				if err != nil {
					_ = rawIn.Close()
					_ = rawOut.Close()
					return
				}
				_ = rawIn.CloseWrite()
			}()
			wg.Wait()
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bufPtr := proxyCopyBufPool.Get().(*[]byte)
		defer proxyCopyBufPool.Put(bufPtr)
		buf := *bufPtr
		var fatalErr bool
		for {
			n, rerr := inConn.Read(buf)
			if n > 0 {
				nw, werr := outConn.Write(buf[:n])
				if nw > 0 {
					u := uint64(nw)
					sess.txBytes.Add(u)
					e.inMonitor.AddCount(u, 0)
					e.outMonitor.AddCount(0, u)
				}
				if werr != nil {
					fatalErr = true
					break
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					fatalErr = true
				}
				break
			}
		}
		if fatalErr {
			_ = inConn.Close()
			_ = outConn.Close()
			return
		}
		closeWriteConn(outConn)
	}()
	go func() {
		defer wg.Done()
		bufPtr := proxyCopyBufPool.Get().(*[]byte)
		defer proxyCopyBufPool.Put(bufPtr)
		buf := *bufPtr
		var fatalErr bool
		for {
			n, rerr := outConn.Read(buf)
			if n > 0 {
				nw, werr := inConn.Write(buf[:n])
				if nw > 0 {
					u := uint64(nw)
					sess.rxBytes.Add(u)
					e.outMonitor.AddCount(u, 0)
					e.inMonitor.AddCount(0, u)
				}
				if werr != nil {
					fatalErr = true
					break
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					fatalErr = true
				}
				break
			}
		}
		if fatalErr {
			_ = inConn.Close()
			_ = outConn.Close()
			return
		}
		closeWriteConn(inConn)
	}()
	wg.Wait()
}

func unwrapTCPConn(c net.Conn) (*net.TCPConn, []byte, bool) {
	var prefix []byte
	for {
		if tc, ok := c.(*net.TCPConn); ok {
			return tc, prefix, true
		}
		bc, ok := c.(*bufferedConn)
		if !ok {
			return nil, nil, false
		}
		if len(bc.buf) > 0 {
			if len(prefix) == 0 {
				prefix = bc.buf
			} else {
				merged := make([]byte, len(prefix)+len(bc.buf))
				copy(merged, prefix)
				copy(merged[len(prefix):], bc.buf)
				prefix = merged
			}
		}
		c = bc.Conn
	}
}

func (e *proxyEngine) pipeUDPExport(dstConn, stream net.Conn, idleTimeout time.Duration, sess *activeProxySession) {
	var closeOnce sync.Once
	stop := func() {
		closeOnce.Do(func() {
			_ = dstConn.Close()
			_ = stream.Close()
		})
	}
	stopShutdown := context.AfterFunc(e.ctx, stop)
	defer stopShutdown()
	refreshWindow := idleTimeout / 4
	if refreshWindow <= 0 {
		refreshWindow = time.Millisecond
	}
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	var wg sync.WaitGroup
	wg.Add(2)
	// Tunnel -> remote UDP target (pooled reusable receive buffer, coarse deadline refresh).
	go func() {
		defer wg.Done()
		defer stop()
		bufPtr := proxyUDPBufPool.Get().(*[]byte)
		defer proxyUDPBufPool.Put(bufPtr)
		buf := *bufPtr
		var lastDeadline time.Time
		for {
			now := time.Now()
			if now.Sub(lastDeadline) >= refreshWindow {
				_ = stream.SetReadDeadline(now.Add(idleTimeout))
				lastDeadline = now
			}
			pkt, err := readUDPFrameInto(stream, buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, lastActive.Load())) < idleTimeout {
					lastDeadline = time.Time{}
					continue
				}
				return
			}
			if len(pkt) == 0 {
				continue
			}
			lastActive.Store(time.Now().UnixNano())
			if _, werr := dstConn.Write(pkt); werr != nil {
				return
			}
			u := uint64(len(pkt))
			sess.txBytes.Add(u)
			e.inMonitor.AddCount(u, 0)
			e.outMonitor.AddCount(0, u)
		}
	}()
	// Remote UDP target -> tunnel (pooled in-place 2-byte length header, zero allocs per packet).
	go func() {
		defer wg.Done()
		defer stop()
		framePtr := proxyUDPFrameBufPool.Get().(*[]byte)
		defer proxyUDPFrameBufPool.Put(framePtr)
		frameBuf := *framePtr
		var lastDeadline time.Time
		for {
			now := time.Now()
			if now.Sub(lastDeadline) >= refreshWindow {
				_ = dstConn.SetReadDeadline(now.Add(idleTimeout))
				lastDeadline = now
			}
			n, rerr := dstConn.Read(frameBuf[2:])
			if rerr != nil {
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() && time.Since(time.Unix(0, lastActive.Load())) < idleTimeout {
					lastDeadline = time.Time{}
					continue
				}
				return
			}
			if n <= 0 {
				continue
			}
			lastActive.Store(time.Now().UnixNano())
			binary.BigEndian.PutUint16(frameBuf[:2], uint16(n))
			if _, werr := stream.Write(frameBuf[:2+n]); werr != nil {
				return
			}
			u := uint64(n)
			sess.rxBytes.Add(u)
			e.outMonitor.AddCount(u, 0)
			e.inMonitor.AddCount(0, u)
		}
	}()
	wg.Wait()
}

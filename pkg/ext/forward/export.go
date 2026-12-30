package forward

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func (e *forwardEngine) startTunnelInbound(idx int, in model.ForwardInboundConfig) error {
	nets, err := model.EffectiveForwardNetworks(in.Networks)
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
	tag := strings.TrimSpace(in.Tag)
	if tag == "" {
		tag = fmt.Sprintf("inbound-%d", idx)
	}
	var tcpOb, udpOb *forwardOutboundSpec
	if allowTCP {
		tcpOb, err = e.selectOutbound(tag, "tcp", in.DefaultOutbound)
		if err != nil {
			return err
		}
	}
	if allowUDP {
		udpOb, err = e.selectOutbound(tag, "udp", in.DefaultOutbound)
		if err != nil {
			return err
		}
	}
	ep := strings.TrimSpace(in.Endpoint)
	opts := nxtransport.ListenOptions{
		InstanceID:      e.instanceID,
		EndpointKey:     ep,
		Backend:         e.resolveBackendKey(in.Backend),
		TransportPolicy: in.TransportPolicy.Clone(),
		Metadata: map[string]string{
			"serviceEndpoint": ep,
		},
	}
	ln, err := nxtransport.DefaultRegistry().ListenStream(e.ctx, opts)
	if err != nil {
		return fmt.Errorf("ext/forward: listen inbound %q (%s): %w", tag, ep, err)
	}
	e.addCloser(ln)

	idleTimeout := defaultUDPIdleTimeout
	if in.IdleTimeoutSec > 0 {
		idleTimeout = time.Duration(in.IdleTimeoutSec) * time.Second
	}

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
				e.handleTunnelInboundStream(tag, ep, tcpOb, udpOb, idleTimeout, st)
			}(stream)
		}
	}()
	return nil
}

func (e *forwardEngine) handleTunnelInboundStream(tag, ep string, tcpOb, udpOb *forwardOutboundSpec, idleTimeout time.Duration, stream net.Conn) {
	defer func() { _ = stream.Close() }()
	stopClose := context.AfterFunc(e.ctx, func() {
		_ = stream.Close()
	})
	defer stopClose()

	meta := extractStreamMeta(stream)
	peerID := meta.RemotePeerID

	_ = stream.SetReadDeadline(time.Now().Add(defaultForwardDialWait))
	proto, err := readProtoHeader(stream)
	if err != nil {
		return
	}
	_ = stream.SetReadDeadline(time.Time{})

	switch proto {
	case forwardProtoTCP:
		if tcpOb == nil {
			return
		}
		if tcpOb.protocol != "direct" {
			dCtx, cancel := context.WithTimeout(e.ctx, defaultForwardDialWait)
			nextStream, derr := nxtransport.DefaultRegistry().DialStream(dCtx, e.buildOutboundDialOpts(tcpOb))
			cancel()
			if derr != nil {
				if l := logger.GetLogger(e.ctx); l != nil {
					l.Warn("forward relay tcp dial failed", "instanceId", e.instanceID, "inbound", tag, "outbound", tcpOb.tag, "target", tcpOb.target, "err", derr)
				}
				return
			}
			defer func() { _ = nextStream.Close() }()
			if herr := writeProtoHeader(nextStream, forwardProtoTCP); herr != nil {
				return
			}
			sess := e.trackSession(model.LocalSessionRecord{
				Network:       "tcp",
				SrcAddr:       meta.PeerAddr,
				DstAddr:       tcpOb.target,
				InboundTag:    tag,
				OutboundTag:   tcpOb.tag,
				PeerID:        peerID,
				PathType:      meta.PathType,
				PathTransport: meta.PathTransport,
				PeerAddr:      meta.PeerAddr,
				RemotePeerID:  meta.RemotePeerID,
				RelayPeerID:   meta.RelayPeerID,
			})
			defer e.finishSession(sess)
			e.pipeTCP(stream, nextStream, sess)
			return
		}
		dstConn, derr := (&net.Dialer{Timeout: defaultForwardDialWait}).DialContext(e.ctx, "tcp", tcpOb.target)
		if derr != nil {
			if l := logger.GetLogger(e.ctx); l != nil {
				l.Warn("forward direct tcp dial failed", "instanceId", e.instanceID, "inbound", tag, "endpoint", ep, "outbound", tcpOb.tag, "target", tcpOb.target, "err", derr)
			}
			return
		}
		defer func() { _ = dstConn.Close() }()

		sess := e.trackSession(model.LocalSessionRecord{
			Network:       "tcp",
			SrcAddr:       meta.PeerAddr,
			DstAddr:       tcpOb.target,
			InboundTag:    tag,
			OutboundTag:   tcpOb.tag,
			PeerID:        peerID,
			PathType:      meta.PathType,
			PathTransport: meta.PathTransport,
			PeerAddr:      meta.PeerAddr,
			RemotePeerID:  meta.RemotePeerID,
			RelayPeerID:   meta.RelayPeerID,
		})
		defer e.finishSession(sess)
		e.pipeTCP(stream, dstConn, sess)

	case forwardProtoUDP:
		if udpOb == nil {
			return
		}
		if udpOb.protocol != "direct" {
			dCtx, cancel := context.WithTimeout(e.ctx, defaultForwardDialWait)
			nextStream, derr := nxtransport.DefaultRegistry().DialStream(dCtx, e.buildOutboundDialOpts(udpOb))
			cancel()
			if derr != nil {
				if l := logger.GetLogger(e.ctx); l != nil {
					l.Warn("forward relay udp dial failed", "instanceId", e.instanceID, "inbound", tag, "outbound", udpOb.tag, "target", udpOb.target, "err", derr)
				}
				return
			}
			defer func() { _ = nextStream.Close() }()
			if herr := writeProtoHeader(nextStream, forwardProtoUDP); herr != nil {
				return
			}
			sess := e.trackSession(model.LocalSessionRecord{
				Network:       "udp",
				SrcAddr:       meta.PeerAddr,
				DstAddr:       udpOb.target,
				InboundTag:    tag,
				OutboundTag:   udpOb.tag,
				PeerID:        peerID,
				PathType:      meta.PathType,
				PathTransport: meta.PathTransport,
				PeerAddr:      meta.PeerAddr,
				RemotePeerID:  meta.RemotePeerID,
				RelayPeerID:   meta.RelayPeerID,
			})
			defer e.finishSession(sess)
			e.pipeTCP(stream, nextStream, sess)
			return
		}
		dstConn, derr := (&net.Dialer{Timeout: defaultForwardDialWait}).DialContext(e.ctx, "udp", udpOb.target)
		if derr != nil {
			if l := logger.GetLogger(e.ctx); l != nil {
				l.Warn("forward direct udp dial failed", "instanceId", e.instanceID, "inbound", tag, "endpoint", ep, "outbound", udpOb.tag, "target", udpOb.target, "err", derr)
			}
			return
		}
		defer func() { _ = dstConn.Close() }()

		sess := e.trackSession(model.LocalSessionRecord{
			Network:       "udp",
			SrcAddr:       meta.PeerAddr,
			DstAddr:       udpOb.target,
			InboundTag:    tag,
			OutboundTag:   udpOb.tag,
			PeerID:        peerID,
			PathType:      meta.PathType,
			PathTransport: meta.PathTransport,
			PeerAddr:      meta.PeerAddr,
			RemotePeerID:  meta.RemotePeerID,
			RelayPeerID:   meta.RelayPeerID,
		})
		defer e.finishSession(sess)
		e.pipeUDPExport(dstConn, stream, idleTimeout, sess)
	}
}

var forwardCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64<<10)
		return &b
	},
}

var forwardUDPBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxUDPDatagramBytes)
		return &b
	},
}

var forwardUDPFrameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2+maxUDPDatagramBytes)
		return &b
	},
}

func (e *forwardEngine) pipeTCP(inConn, outConn net.Conn, sess *activeForwardSession) {
	stopShutdown := context.AfterFunc(e.ctx, func() {
		_ = inConn.Close()
		_ = outConn.Close()
	})
	defer stopShutdown()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bufPtr := forwardCopyBufPool.Get().(*[]byte)
		defer forwardCopyBufPool.Put(bufPtr)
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
		bufPtr := forwardCopyBufPool.Get().(*[]byte)
		defer forwardCopyBufPool.Put(bufPtr)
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

func writeProtoHeader(w io.Writer, proto byte) error {
	hdr := [2]byte{forwardProtoMagic, proto}
	_, err := w.Write(hdr[:])
	return err
}

func readProtoHeader(r io.Reader) (byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	if hdr[0] != forwardProtoMagic {
		return 0, errors.New("ext/forward: invalid protocol header magic")
	}
	if hdr[1] != forwardProtoTCP && hdr[1] != forwardProtoUDP {
		return 0, fmt.Errorf("ext/forward: unsupported protocol code %d", hdr[1])
	}
	return hdr[1], nil
}

func writeUDPFrameBuf(w io.Writer, scratch, payload []byte) error {
	if len(payload) > 0xFFFF {
		return fmt.Errorf("ext/forward: udp datagram too large (%d bytes)", len(payload))
	}
	need := 2 + len(payload)
	buf := scratch
	if len(buf) < need {
		buf = make([]byte, need)
	}
	binary.BigEndian.PutUint16(buf[:2], uint16(len(payload)))
	copy(buf[2:need], payload)
	_, err := w.Write(buf[:need])
	return err
}

func readUDPFrameInto(r io.Reader, buf []byte) ([]byte, error) {
	// Reuse buf[:2] as header scratch when available so the common path allocates 0 bytes.
	var hdr []byte
	if len(buf) >= 2 {
		hdr = buf[:2]
	} else {
		var tmp [2]byte
		hdr = tmp[:]
	}
	// Read first header byte separately so a clean idle timeout with 0 bytes consumed
	// remains retryable, while a mid-frame timeout returns a non-timeout framing error
	// instead of letting callers continue on a desynchronized stream.
	if _, err := io.ReadFull(r, hdr[:1]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, hdr[1:2]); err != nil {
		return nil, fmt.Errorf("ext/forward: truncated udp frame header: %v", err)
	}
	n := int(binary.BigEndian.Uint16(hdr[:2]))
	if n == 0 {
		return nil, nil
	}
	if n > maxUDPDatagramBytes {
		return nil, fmt.Errorf("ext/forward: udp frame size %d exceeds max datagram %d", n, maxUDPDatagramBytes)
	}
	dst := buf
	if len(dst) < n {
		dst = make([]byte, n)
	}
	if _, err := io.ReadFull(r, dst[:n]); err != nil {
		return nil, fmt.Errorf("ext/forward: truncated udp frame payload: %v", err)
	}
	return dst[:n], nil
}

func closeWriteConn(c net.Conn) {
	if c == nil {
		return
	}
	if cw, ok := c.(nxtransport.CloseWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = c.Close()
}

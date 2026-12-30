package forward

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func (e *forwardEngine) startListenUDP(tag string, in model.ForwardInboundConfig, ob *forwardOutboundSpec) error {
	pc, err := (&net.ListenConfig{}).ListenPacket(e.ctx, "udp", strings.TrimSpace(in.Listen))
	if err != nil {
		return fmt.Errorf("ext/forward: listen udp %s: %w", in.Listen, err)
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return fmt.Errorf("ext/forward: listen udp %s: expected *net.UDPConn, got %T", in.Listen, pc)
	}
	e.addCloser(udpConn)

	idleTimeout := defaultUDPIdleTimeout
	if in.IdleTimeoutSec > 0 {
		idleTimeout = time.Duration(in.IdleTimeoutSec) * time.Second
	}

	type udpPeerTunnel struct {
		clientAP   netip.AddrPort
		conn       net.Conn
		framed     bool
		sess       *activeForwardSession
		lastActive atomic.Int64
		writeMu    sync.Mutex
		closeOnce  sync.Once
	}
	closeTunnel := func(t *udpPeerTunnel) {
		t.closeOnce.Do(func() {
			_ = t.conn.Close()
		})
	}

	var (
		natMu sync.Mutex
		nat   = make(map[netip.AddrPort]*udpPeerTunnel)
	)

	// Periodic idle reaper for UDP NAT entries.
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ticker := time.NewTicker(idleTimeout / 2)
		if idleTimeout < 2*time.Second {
			ticker.Reset(time.Second)
		}
		defer ticker.Stop()
		for {
			select {
			case <-e.ctx.Done():
				natMu.Lock()
				for k, t := range nat {
					closeTunnel(t)
					delete(nat, k)
				}
				natMu.Unlock()
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-idleTimeout).UnixNano()
				natMu.Lock()
				for k, t := range nat {
					if t.lastActive.Load() < cutoff {
						closeTunnel(t)
						delete(nat, k)
					}
				}
				natMu.Unlock()
			}
		}
	}()

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer func() {
			natMu.Lock()
			for k, t := range nat {
				closeTunnel(t)
				delete(nat, k)
			}
			natMu.Unlock()
		}()
		buf := make([]byte, maxUDPDatagramBytes)
		writeScratch := make([]byte, 2+maxUDPDatagramBytes)
		for {
			n, clientAP, rerr := udpConn.ReadFromUDPAddrPort(buf)
			if rerr != nil {
				return
			}
			if n <= 0 {
				continue
			}
			pkt := buf[:n]

			natMu.Lock()
			tun := nat[clientAP]
			atLimit := tun == nil && len(nat) >= 2048
			natMu.Unlock()
			if atLimit {
				continue
			}

			if tun == nil {
				var (
					upConn net.Conn
					framed bool
					meta   nxtransport.StreamPathMeta
					derr   error
				)
				if ob.protocol == "direct" {
					upConn, derr = (&net.Dialer{Timeout: defaultForwardDialWait}).DialContext(e.ctx, "udp", ob.target)
					meta = nxtransport.StreamPathMeta{PathType: "direct", PathTransport: "udp", PeerAddr: ob.target}
				} else {
					dCtx, cancel := context.WithTimeout(e.ctx, defaultForwardDialWait)
					var stream nxtransport.StreamConn
					stream, derr = nxtransport.DefaultRegistry().DialStream(dCtx, e.buildOutboundDialOpts(ob))
					cancel()
					if derr == nil {
						if herr := writeProtoHeader(stream, forwardProtoUDP); herr != nil {
							_ = stream.Close()
							continue
						}
						meta = extractStreamMeta(stream)
						upConn = stream
						framed = true
					}
				}
				if derr != nil {
					if l := logger.GetLogger(e.ctx); l != nil {
						l.Warn("forward udp dial failed", "instanceId", e.instanceID, "inbound", tag, "outbound", ob.tag, "target", ob.target, "err", derr)
					}
					continue
				}
				peerID := meta.RemotePeerID
				if peerID == "" {
					peerID = ob.target
				}
				sess := e.trackSession(model.LocalSessionRecord{
					Network:       "udp",
					SrcAddr:       clientAP.String(),
					DstAddr:       ob.target,
					InboundTag:    tag,
					OutboundTag:   ob.tag,
					PeerID:        peerID,
					PathType:      meta.PathType,
					PathTransport: meta.PathTransport,
					PeerAddr:      meta.PeerAddr,
					RemotePeerID:  meta.RemotePeerID,
					RelayPeerID:   meta.RelayPeerID,
				})
				tun = &udpPeerTunnel{
					clientAP: clientAP,
					conn:     upConn,
					framed:   framed,
					sess:     sess,
				}
				tun.lastActive.Store(time.Now().UnixNano())

				natMu.Lock()
				if e.ctx.Err() != nil {
					natMu.Unlock()
					_ = upConn.Close()
					e.finishSession(sess)
					return
				}
				if existing, ok := nat[clientAP]; ok {
					natMu.Unlock()
					_ = upConn.Close()
					e.finishSession(sess)
					tun = existing
				} else {
					nat[clientAP] = tun
					natMu.Unlock()
					e.wg.Add(1)
					go func(t *udpPeerTunnel, k netip.AddrPort) {
						defer e.wg.Done()
						defer func() {
							natMu.Lock()
							if nat[k] == t {
								delete(nat, k)
							}
							natMu.Unlock()
							closeTunnel(t)
							e.finishSession(t.sess)
						}()
						respBufPtr := forwardUDPBufPool.Get().(*[]byte)
						defer forwardUDPBufPool.Put(respBufPtr)
						respBuf := *respBufPtr
						for {
							var (
								resp []byte
								err  error
							)
							if t.framed {
								resp, err = readUDPFrameInto(t.conn, respBuf)
							} else {
								nr, rerr := t.conn.Read(respBuf)
								if rerr != nil {
									err = rerr
								} else {
									resp = respBuf[:nr]
								}
							}
							if err != nil {
								return
							}
							if len(resp) == 0 {
								continue
							}
							t.lastActive.Store(time.Now().UnixNano())
							if _, werr := udpConn.WriteToUDPAddrPort(resp, t.clientAP); werr != nil {
								return
							}
							u := uint64(len(resp))
							t.sess.rxBytes.Add(u)
							e.outMonitor.AddCount(u, 0)
							e.inMonitor.AddCount(0, u)
						}
					}(tun, clientAP)
				}
			}

			tun.lastActive.Store(time.Now().UnixNano())
			tun.writeMu.Lock()
			var werr error
			if tun.framed {
				werr = writeUDPFrameBuf(tun.conn, writeScratch, pkt)
			} else {
				_, werr = tun.conn.Write(pkt)
			}
			tun.writeMu.Unlock()
			if werr != nil {
				closeTunnel(tun)
				continue
			}
			u := uint64(len(pkt))
			tun.sess.txBytes.Add(u)
			e.inMonitor.AddCount(u, 0)
			e.outMonitor.AddCount(0, u)
		}
	}()
	return nil
}

func (e *forwardEngine) pipeUDPExport(dstConn, stream net.Conn, idleTimeout time.Duration, sess *activeForwardSession) {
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
	// Tunnel -> local UDP target (pooled reusable receive buffer, coarse deadline refresh).
	go func() {
		defer wg.Done()
		defer stop()
		bufPtr := forwardUDPBufPool.Get().(*[]byte)
		defer forwardUDPBufPool.Put(bufPtr)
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
	// Local UDP target -> tunnel (pooled in-place 2-byte length header, zero allocs per packet).
	go func() {
		defer wg.Done()
		defer stop()
		framePtr := forwardUDPFrameBufPool.Get().(*[]byte)
		defer forwardUDPFrameBufPool.Put(framePtr)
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

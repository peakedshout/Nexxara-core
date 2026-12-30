package proxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const (
	socksVersion5 = byte(0x05)

	socksMethodNoAuth   = byte(0x00)
	socksMethodUserPass = byte(0x02)
	socksMethodNoAccept = byte(0xFF)

	socksCmdConnect      = byte(0x01)
	socksCmdUDPAssociate = byte(0x03)

	socksRepSucceeded          = byte(0x00)
	socksRepGeneralFailure     = byte(0x01)
	socksRepNotAllowed         = byte(0x02)
	socksRepNetworkUnreachable = byte(0x03)
	socksRepCmdNotSupported    = byte(0x07)
)

func (e *proxyEngine) handleSocks5Conn(in *inboundSpec, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	stopClose := context.AfterFunc(e.ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()

	_ = conn.SetDeadline(time.Now().Add(defaultProxyDialWait))
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != socksVersion5 {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if nMethods > 0 {
		if _, err := io.ReadFull(conn, methods); err != nil {
			return
		}
	}

	requireAuth := in.auth != nil && (in.auth.Username != "" || in.auth.Password != "")
	if requireAuth {
		if !bytes.Contains(methods, []byte{socksMethodUserPass}) {
			_, _ = conn.Write([]byte{socksVersion5, socksMethodNoAccept})
			return
		}
		if _, err := conn.Write([]byte{socksVersion5, socksMethodUserPass}); err != nil {
			return
		}
		if !verifySocks5UserPass(conn, in.auth) {
			return
		}
	} else {
		if !bytes.Contains(methods, []byte{socksMethodNoAuth}) {
			_, _ = conn.Write([]byte{socksVersion5, socksMethodNoAccept})
			return
		}
		if _, err := conn.Write([]byte{socksVersion5, socksMethodNoAuth}); err != nil {
			return
		}
	}

	// Read SOCKS5 request: VER(1) CMD(1) RSV(1) ATYP+DST.ADDR+DST.PORT
	var reqHdr [3]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != socksVersion5 {
		return
	}
	dst, err := readSocksAddr(conn)
	if err != nil {
		_ = writeSocks5Reply(conn, socksRepGeneralFailure, targetAddr{Host: "0.0.0.0", Port: 0})
		return
	}
	_ = conn.SetDeadline(time.Time{})

	switch reqHdr[1] {
	case socksCmdConnect:
		e.handleSocks5Connect(in, conn, dst)
	case socksCmdUDPAssociate:
		if !in.enableUDP {
			_ = writeSocks5Reply(conn, socksRepCmdNotSupported, targetAddr{Host: "0.0.0.0", Port: 0})
			return
		}
		e.handleSocks5UDPAssociate(in, conn)
	default:
		_ = writeSocks5Reply(conn, socksRepCmdNotSupported, targetAddr{Host: "0.0.0.0", Port: 0})
	}
}

func verifySocks5UserPass(conn net.Conn, auth *model.ProxyAuthConfig) bool {
	var vh [2]byte
	if _, err := io.ReadFull(conn, vh[:]); err != nil || vh[0] != 0x01 {
		return false
	}
	uLen := int(vh[1])
	uBuf := make([]byte, uLen)
	if uLen > 0 {
		if _, err := io.ReadFull(conn, uBuf); err != nil {
			return false
		}
	}
	var pl [1]byte
	if _, err := io.ReadFull(conn, pl[:]); err != nil {
		return false
	}
	pLen := int(pl[0])
	pBuf := make([]byte, pLen)
	if pLen > 0 {
		if _, err := io.ReadFull(conn, pBuf); err != nil {
			return false
		}
	}
	uOK := subtle.ConstantTimeCompare(uBuf, []byte(auth.Username)) == 1
	pOK := subtle.ConstantTimeCompare(pBuf, []byte(auth.Password)) == 1
	if !uOK || !pOK {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := conn.Write([]byte{0x01, 0x00})
	return err == nil
}

func writeSocks5Reply(w io.Writer, rep byte, bindAddr targetAddr) error {
	addrBytes, err := encodeSocksAddr(bindAddr)
	if err != nil {
		addrBytes = []byte{proxyAtypIPv4, 0, 0, 0, 0, 0, 0}
	}
	resp := make([]byte, 3+len(addrBytes))
	resp[0] = socksVersion5
	resp[1] = rep
	resp[2] = 0x00
	copy(resp[3:], addrBytes)
	_, err = w.Write(resp)
	return err
}

func (e *proxyEngine) handleSocks5Connect(in *inboundSpec, clientConn net.Conn, dst targetAddr) {
	// If sniffing is enabled, reply succeeded first so the client sends its TLS ClientHello / HTTP request,
	// then non-destructively peek the first payload before routing & dialing!
	if in.sniffEnable {
		if err := writeSocks5Reply(clientConn, socksRepSucceeded, targetAddr{Host: "0.0.0.0", Port: 0}); err != nil {
			return
		}
		var sn sniffResult
		clientConn, sn = sniffConn(clientConn)
		e.dispatchTCP(in, clientConn, dst, sn, nil)
		return
	}

	e.dispatchTCP(in, clientConn, dst, sniffResult{}, func(err error) error {
		if err == nil {
			return writeSocks5Reply(clientConn, socksRepSucceeded, targetAddr{Host: "0.0.0.0", Port: 0})
		}
		rep := socksRepNetworkUnreachable
		if errors.Is(err, errProxyBlocked) {
			rep = socksRepNotAllowed
		}
		_ = writeSocks5Reply(clientConn, rep, targetAddr{Host: "0.0.0.0", Port: 0})
		return err
	})
}

const maxSocks5UDPEntries = 2048

func (e *proxyEngine) handleSocks5UDPAssociate(in *inboundSpec, tcpCtrl net.Conn) {
	bindIP := net.IPv4(127, 0, 0, 1)
	bindZone := ""
	if ta, ok := tcpCtrl.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil && !ta.IP.IsUnspecified() {
		bindIP = ta.IP
		bindZone = ta.Zone
	}
	var expectedClientIP netip.Addr
	if ra, ok := tcpCtrl.RemoteAddr().(*net.TCPAddr); ok && ra.IP != nil {
		if addr, ok2 := netip.AddrFromSlice(ra.IP); ok2 {
			expectedClientIP = addr.Unmap()
		}
	}
	udpAddr := &net.UDPAddr{IP: bindIP, Port: 0, Zone: bindZone}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		_ = writeSocks5Reply(tcpCtrl, socksRepGeneralFailure, targetAddr{Host: "0.0.0.0", Port: 0})
		return
	}
	defer func() { _ = udpConn.Close() }()

	actual := udpConn.LocalAddr().(*net.UDPAddr)
	if err := writeSocks5Reply(tcpCtrl, socksRepSucceeded, targetAddr{
		Host: actual.IP.String(),
		Port: uint16(actual.Port),
	}); err != nil {
		return
	}

	assocCtx, assocCancel := context.WithCancel(e.ctx)
	defer assocCancel()
	// Ensure engine shutdown or association cancellation unblocks both tcpCtrl.Read and udpConn.ReadFromUDP
	// so proxyEngine.Close() never deadlocks waiting on e.wg.
	stopShutdown := context.AfterFunc(assocCtx, func() {
		_ = udpConn.Close()
		_ = tcpCtrl.Close()
	})
	defer stopShutdown()

	var auxWg sync.WaitGroup
	// Per RFC 1928, UDP association terminates when the controlling TCP connection closes.
	auxWg.Add(1)
	go func() {
		defer auxWg.Done()
		var tmp [16]byte
		for {
			if _, rerr := tcpCtrl.Read(tmp[:]); rerr != nil {
				assocCancel()
				_ = udpConn.Close()
				return
			}
		}
	}()

	type udpRouteEntry struct {
		clientAP   netip.AddrPort
		dst        targetAddr
		outbound   string
		conn       net.Conn
		framed     bool // true when backed by cluster proxy wire stream; false when direct net.Conn
		sess       *activeProxySession
		lastActive atomic.Int64
		writeMu    sync.Mutex
		closeOnce  sync.Once
	}
	closeEntry := func(u *udpRouteEntry) {
		u.closeOnce.Do(func() {
			_ = u.conn.Close()
		})
	}

	type socks5UDPKey struct {
		client netip.AddrPort
		obTag  string
		dst    targetAddr
	}
	var (
		mu      sync.Mutex
		entries = make(map[socks5UDPKey]*udpRouteEntry)
	)
	defer func() {
		assocCancel()
		_ = udpConn.Close()
		_ = tcpCtrl.Close()
		mu.Lock()
		for k, u := range entries {
			closeEntry(u)
			delete(entries, k)
		}
		mu.Unlock()
		auxWg.Wait()
	}()

	// Idle reaper for UDP target tunnels.
	auxWg.Add(1)
	go func() {
		defer auxWg.Done()
		interval := in.idleTimeout / 2
		if interval < time.Second {
			interval = time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-assocCtx.Done():
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-in.idleTimeout).UnixNano()
				mu.Lock()
				for k, u := range entries {
					if u.lastActive.Load() < cutoff {
						closeEntry(u)
						delete(entries, k)
					}
				}
				mu.Unlock()
			}
		}
	}()

	bufPtr := proxyUDPBufPool.Get().(*[]byte)
	defer proxyUDPBufPool.Put(bufPtr)
	buf := *bufPtr
	writeScratchPtr := proxyUDPFrameBufPool.Get().(*[]byte)
	defer proxyUDPFrameBufPool.Put(writeScratchPtr)
	writeScratch := *writeScratchPtr
	for {
		n, clientAP, rerr := udpConn.ReadFromUDPAddrPort(buf)
		if rerr != nil {
			return
		}
		// RFC 1928 §7: drop UDP datagrams from any source IP other than the authenticated TCP control peer.
		if clientAP.IsValid() {
			unmapped := clientAP.Addr().Unmap()
			if expectedClientIP.IsValid() && unmapped != expectedClientIP {
				continue
			}
			clientAP = netip.AddrPortFrom(unmapped, clientAP.Port())
		} else if expectedClientIP.IsValid() {
			continue
		}
		dst, payload, ok := parseSocks5UDPDatagram(buf[:n])
		if !ok || len(payload) == 0 {
			continue
		}

		obTag := e.router.selectOutboundContext(e.ctx, routeContext{
			Inbound: in.tag,
			Network: "udp",
			Host:    dst.Host,
			RawHost: dst.Host,
			Port:    dst.Port,
		}, in.defaultOutbound)
		ob := e.lookupOutbound(obTag)
		if ob == nil || ob.protocol == "block" {
			globalProxyMetrics.reqBlock.Add(1)
			continue
		}

		key := socks5UDPKey{client: clientAP, obTag: obTag, dst: dst}
		mu.Lock()
		entry := entries[key]
		mu.Unlock()

		if entry == nil {
			mu.Lock()
			atLimit := len(entries) >= maxSocks5UDPEntries
			mu.Unlock()
			if atLimit {
				continue
			}
			if ob.protocol == "cluster" {
				globalProxyMetrics.reqCluster.Add(1)
			} else {
				globalProxyMetrics.reqDirect.Add(1)
			}
			dCtx, cancel := context.WithTimeout(assocCtx, ob.dialTimeout)
			upConn, framed, meta, derr := e.dialOutboundUDP(dCtx, ob, dst)
			cancel()
			if derr != nil {
				if l := logger.GetLogger(e.ctx); l != nil {
					l.Warn("proxy socks5 udp dial failed", "instanceId", e.instanceID, "inbound", in.tag, "outbound", obTag, "dst", dst.String(), "err", derr)
				}
				continue
			}
			peerID := meta.RemotePeerID
			if peerID == "" {
				peerID = obTag
			}
			sess := e.trackSession(model.LocalSessionRecord{
				Network:       "udp",
				SrcAddr:       clientAP.String(),
				DstAddr:       dst.String(),
				InboundTag:    in.tag,
				OutboundTag:   obTag,
				PeerID:        peerID,
				PathType:      meta.PathType,
				PathTransport: meta.PathTransport,
				PeerAddr:      meta.PeerAddr,
				RemotePeerID:  meta.RemotePeerID,
				RelayPeerID:   meta.RelayPeerID,
			})
			entry = &udpRouteEntry{
				clientAP: clientAP,
				dst:      dst,
				outbound: obTag,
				conn:     upConn,
				framed:   framed,
				sess:     sess,
			}
			entry.lastActive.Store(time.Now().UnixNano())

			mu.Lock()
			if existing, exists := entries[key]; exists {
				mu.Unlock()
				_ = upConn.Close()
				e.finishSession(sess)
				entry = existing
			} else {
				entries[key] = entry
				mu.Unlock()
				e.wg.Add(1)
				go func(u *udpRouteEntry, k socks5UDPKey) {
					defer e.wg.Done()
					defer func() {
						mu.Lock()
						if entries[k] == u {
							delete(entries, k)
						}
						mu.Unlock()
						closeEntry(u)
						e.finishSession(u.sess)
					}()
					addrBytes, aerr := encodeSocksAddr(u.dst)
					if aerr != nil {
						return
					}
					hdrLen := 3 + len(addrBytes)
					respBuf := make([]byte, hdrLen+maxUDPDatagramBytes)
					copy(respBuf[3:hdrLen], addrBytes)
					for {
						var resp []byte
						if u.framed {
							var err error
							resp, err = readUDPFrameInto(u.conn, respBuf[hdrLen:])
							if err != nil {
								return
							}
						} else {
							rn, err := u.conn.Read(respBuf[hdrLen:])
							if err != nil {
								return
							}
							resp = respBuf[hdrLen : hdrLen+rn]
						}
						if len(resp) == 0 || hdrLen+len(resp) > maxUDPDatagramBytes {
							continue
						}
						u.lastActive.Store(time.Now().UnixNano())
						if _, werr := udpConn.WriteToUDPAddrPort(respBuf[:hdrLen+len(resp)], u.clientAP); werr != nil {
							return
						}
						uBytes := uint64(len(resp))
						u.sess.rxBytes.Add(uBytes)
						e.outMonitor.AddCount(uBytes, 0)
						e.inMonitor.AddCount(0, uBytes)
					}
				}(entry, key)
			}
		}

		entry.lastActive.Store(time.Now().UnixNano())
		entry.writeMu.Lock()
		var werr error
		if entry.framed {
			werr = writeUDPFrameBuf(entry.conn, writeScratch, payload)
		} else {
			_, werr = entry.conn.Write(payload)
		}
		entry.writeMu.Unlock()
		if werr != nil {
			closeEntry(entry)
			continue
		}
		pBytes := uint64(len(payload))
		entry.sess.txBytes.Add(pBytes)
		e.inMonitor.AddCount(pBytes, 0)
		e.outMonitor.AddCount(0, pBytes)
	}
}

func parseSocks5UDPDatagram(pkt []byte) (targetAddr, []byte, bool) {
	// RSV(2) + FRAG(1) + ATYP + DST.ADDR + DST.PORT + DATA
	if len(pkt) < 7 || pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
		return targetAddr{}, nil, false
	}
	switch pkt[3] {
	case proxyAtypIPv4:
		if len(pkt) < 10 {
			return targetAddr{}, nil, false
		}
		var b4 [4]byte
		copy(b4[:], pkt[4:8])
		return targetAddr{
			Host: netip.AddrFrom4(b4).String(),
			Port: binary.BigEndian.Uint16(pkt[8:10]),
		}, pkt[10:], true
	case proxyAtypIPv6:
		if len(pkt) < 22 {
			return targetAddr{}, nil, false
		}
		var b16 [16]byte
		copy(b16[:], pkt[4:20])
		return targetAddr{
			Host: netip.AddrFrom16(b16).String(),
			Port: binary.BigEndian.Uint16(pkt[20:22]),
		}, pkt[22:], true
	case proxyAtypDomain:
		dlen := int(pkt[4])
		if dlen == 0 || len(pkt) < 5+dlen+2 {
			return targetAddr{}, nil, false
		}
		return targetAddr{
			Host: string(pkt[5 : 5+dlen]),
			Port: binary.BigEndian.Uint16(pkt[5+dlen : 7+dlen]),
		}, pkt[7+dlen:], true
	default:
		return targetAddr{}, nil, false
	}
}

func buildSocks5UDPDatagram(src targetAddr, payload []byte) ([]byte, error) {
	addrBytes, err := encodeSocksAddr(src)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 3+len(addrBytes)+len(payload))
	copy(out[3:], addrBytes)
	copy(out[3+len(addrBytes):], payload)
	return out, nil
}

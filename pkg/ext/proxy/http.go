package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const maxProxyHTTPHeaderBytes = 64 << 10

func (e *proxyEngine) handleHTTPProxyConn(in *inboundSpec, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	stopClose := context.AfterFunc(e.ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()

	_ = conn.SetDeadline(time.Now().Add(defaultProxyDialWait))
	// Bound HTTP request header parsing to 64 KiB to defend against slow/unbounded header OOM DoS.
	hdrLimit := &io.LimitedReader{R: conn, N: maxProxyHTTPHeaderBytes}
	br := bufio.NewReaderSize(hdrLimit, 8192)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	if in.auth != nil && (in.auth.Username != "" || in.auth.Password != "") {
		if !verifyHTTPProxyAuth(req, in.auth) {
			_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Nexxara\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return
		}
	}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		e.handleHTTPConnect(in, conn, br, req)
		return
	}
	e.handleHTTPPlain(in, conn, br, req)
}

func verifyHTTPProxyAuth(req *http.Request, auth *model.ProxyAuthConfig) bool {
	hdr := strings.TrimSpace(req.Header.Get("Proxy-Authorization"))
	if len(hdr) < 6 || !strings.EqualFold(hdr[:6], "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[6:]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(auth.Username)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(auth.Password)) == 1
	return uOK && pOK
}

func (e *proxyEngine) handleHTTPConnect(in *inboundSpec, conn net.Conn, br *bufio.Reader, req *http.Request) {
	rawHost := strings.TrimSpace(req.Host)
	if rawHost == "" {
		rawHost = strings.TrimSpace(req.URL.Host)
	}
	if _, _, err := net.SplitHostPort(rawHost); err != nil {
		rawHost = net.JoinHostPort(strings.Trim(rawHost, "[]"), "443")
	}
	dst, err := parseTargetAddr(rawHost)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}

	// Preserve any bytes already buffered by bufio.Reader.
	clientConn := drainBufioConn(conn, br)

	if in.sniffEnable {
		if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		var sn sniffResult
		clientConn, sn = sniffConn(clientConn)
		e.dispatchTCP(in, clientConn, dst, sn, nil)
		return
	}

	e.dispatchTCP(in, clientConn, dst, sniffResult{}, func(derr error) error {
		if derr == nil {
			_, werr := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			return werr
		}
		if errors.Is(derr, errProxyBlocked) {
			_, _ = clientConn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		} else {
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		}
		return derr
	})
}

func (e *proxyEngine) handleHTTPPlain(in *inboundSpec, conn net.Conn, br *bufio.Reader, req *http.Request) {
	hostPort := strings.TrimSpace(req.URL.Host)
	if hostPort == "" {
		hostPort = strings.TrimSpace(req.Host)
	}
	if hostPort == "" {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		defaultPort := "80"
		if strings.EqualFold(req.URL.Scheme, "https") {
			defaultPort = "443"
		}
		hostPort = net.JoinHostPort(strings.Trim(hostPort, "[]"), defaultPort)
	}
	dst, err := parseTargetAddr(hostPort)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}

	// Sanitize hop-by-hop proxy headers (RFC 9110 §7.6.1) and force Connection: close so
	// HTTP/1.1 clients never reuse the raw TCP pipe for a second request with unstripped
	// Proxy-Authorization headers or a different target host.
	hasConnUpgrade := false
	for _, connVal := range req.Header.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "Upgrade") {
				hasConnUpgrade = true
				break
			}
		}
	}
	isUpgrade := hasConnUpgrade && strings.TrimSpace(req.Header.Get("Upgrade")) != ""
	for _, connVal := range req.Header.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(tok); name != "" &&
				!strings.EqualFold(name, "Content-Length") &&
				!strings.EqualFold(name, "Host") &&
				(!isUpgrade || !strings.EqualFold(name, "Upgrade")) {
				req.Header.Del(name)
			}
		}
	}
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Keep-Alive")
	if !isUpgrade {
		req.Header.Del("Upgrade")
		req.Header.Set("Connection", "close")
	}
	if req.Host == "" {
		req.Host = net.JoinHostPort(dst.Host, strconv.Itoa(int(dst.Port)))
	}

	// Serialize ONLY the rewritten request line + headers (never buffer req.Body into RAM)
	// so large uploads and Expect: 100-continue stream directly without OOM or deadlock.
	targetURI := req.URL.RequestURI()
	if targetURI == "" {
		targetURI = "/"
	}
	var hdrBuf bytes.Buffer
	fmt.Fprintf(&hdrBuf, "%s %s HTTP/%d.%d\r\nHost: %s\r\n", req.Method, targetURI, req.ProtoMajor, req.ProtoMinor, req.Host)
	_ = req.Header.WriteSubset(&hdrBuf, map[string]bool{"Host": true, "Transfer-Encoding": true, "Trailer": true})
	// http.ReadRequest strips Transfer-Encoding and Trailer out of req.Header into dedicated
	// Request fields; re-emit them so chunked uploads preserve valid framing on the origin.
	if len(req.TransferEncoding) > 0 {
		fmt.Fprintf(&hdrBuf, "Transfer-Encoding: %s\r\n", strings.Join(req.TransferEncoding, ", "))
	}
	if len(req.Trailer) > 0 {
		keys := make([]string, 0, len(req.Trailer))
		for k := range req.Trailer {
			keys = append(keys, k)
		}
		fmt.Fprintf(&hdrBuf, "Trailer: %s\r\n", strings.Join(keys, ", "))
	}
	hdrBuf.WriteString("\r\n")

	rem := drainBufioBytes(br)
	var clientConn net.Conn
	if !isUpgrade && len(req.TransferEncoding) == 0 && req.ContentLength >= 0 {
		// Forward strictly this single request's headers + Content-Length body to origin, then
		// discard any pipelined bytes until the peer closes instead of returning premature EOF
		// (which would tear down non-half-close tunnels before the HTTP response returns) and
		// never leaking a follow-up request's Proxy-Authorization or misrouting to another host.
		clientConn = &singleHTTPReqConn{
			Conn: conn,
			r:    io.MultiReader(bytes.NewReader(hdrBuf.Bytes()), io.LimitReader(io.MultiReader(bytes.NewReader(rem), conn), req.ContentLength)),
		}
	} else {
		prefix := append(hdrBuf.Bytes(), rem...)
		clientConn = newBufferedConn(conn, prefix)
	}

	sn := sniffResult{Protocol: "http"}
	if dom := sanitizeSniffedHost(dst.Host); dom != "" {
		sn.Domain = dom
	}

	e.dispatchTCP(in, clientConn, dst, sn, func(derr error) error {
		if derr == nil {
			return nil
		}
		if errors.Is(derr, errProxyBlocked) {
			_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		} else {
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		}
		return derr
	})
}

type singleHTTPReqConn struct {
	net.Conn
	r    io.Reader
	done bool
}

func (c *singleHTTPReqConn) Read(p []byte) (int, error) {
	if !c.done {
		n, err := c.r.Read(p)
		if n > 0 {
			return n, nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		c.done = true
	}
	// Drain and discard any extra pipelined client bytes until the client closes or
	// the server finishes sending the response and closes our write side.
	var discard [512]byte
	for {
		_, err := c.Conn.Read(discard[:])
		if err != nil {
			return 0, err
		}
	}
}

func (c *singleHTTPReqConn) CloseWrite() error {
	// Once the origin response is completely delivered, bound the discard-read loop so
	// HTTP/1.1 keep-alive clients that never send TCP FIN cannot leak this goroutine/socket forever.
	_ = c.Conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func drainBufioBytes(br *bufio.Reader) []byte {
	n := br.Buffered()
	if n <= 0 {
		return nil
	}
	buf := make([]byte, n)
	_, _ = io.ReadFull(br, buf)
	return buf
}

func drainBufioConn(conn net.Conn, br *bufio.Reader) net.Conn {
	return newBufferedConn(conn, drainBufioBytes(br))
}

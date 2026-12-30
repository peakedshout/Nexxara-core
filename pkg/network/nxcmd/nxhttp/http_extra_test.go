package nxhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

type noFlushWriter struct {
	h http.Header
	b []byte
}

func (n *noFlushWriter) Header() http.Header {
	if n.h == nil {
		n.h = make(http.Header)
	}
	return n.h
}

func (n *noFlushWriter) Write(b []byte) (int, error) {
	n.b = append(n.b, b...)
	return len(b), nil
}

func (n *noFlushWriter) WriteHeader(statusCode int) {}

func TestServerAuthAndMuxModes(t *testing.T) {
	server := NewServer(&Config{Type: TypeMuxReject, Auth: func(u, p string) bool { return u == "u" && p == "p" }})
	defer server.Close()
	server.Set("ok", func(c *Context) error {
		_, _ = c.WriteString("ok")
		return nil
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go server.Serve(ln)

	resp, err := http.Get("http://" + ln.Addr().String() + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d", resp.StatusCode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	client := NewClient(&ClientConfig{Host: ln.Addr().String(), Auth: &struct {
		AuthUserName string
		AuthPassword string
	}{AuthUserName: "u", AuthPassword: "p"}})
	defer client.Close()
	if _, err = client.CallBytes(ctx, "ok", ""); err != nil {
		t.Fatal(err)
	}

	serverWait := NewServer(&Config{Type: TypeMuxWait})
	defer serverWait.Close()
	if fn, ok := serverWait.muxCb(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil)); !ok || fn == nil {
		t.Fatal("mux wait should pass")
	} else {
		fn()
	}
}

func TestContextAndClientHelpers(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/x?a=1", nil)
	w := httptest.NewRecorder()
	c := &Context{Context: context.Background(), url: r.URL, h: r.Header, r: nil, w: w, req: r}
	if c.Query().Get("a") != "1" {
		t.Fatal("query mismatch")
	}
	if c.RHeader() == nil || c.WHeader() == nil {
		t.Fatal("headers should not be nil")
	}
	if err := c.Bind(new(string)); err == nil {
		t.Fatal("expected nil body error")
	}

	ctx2 := &Context{Context: context.Background(), url: r.URL, h: r.Header, r: io.NopCloser(http.NoBody), w: w, req: r}
	var body io.ReadCloser
	if err := ctx2.Bind(&body); err != nil {
		t.Fatal(err)
	}
	if body == nil {
		t.Fatal("bind readcloser failed")
	}
	if err := ctx2.Bind((*io.ReadCloser)(nil)); err == nil {
		t.Fatal("expected nil ptr error")
	}

	nf := &noFlushWriter{}
	ctx3 := &Context{Context: context.Background(), w: nf}
	if _, err := ctx3.WriteFlush([]byte("x")); err == nil {
		t.Fatal("expected non flusher error")
	}
	if _, err := ctx3.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := ctx3.WriteLn([]byte("b")); err != nil {
		t.Fatal(err)
	}
	if _, err := ctx3.WriteString("c"); err != nil {
		t.Fatal(err)
	}
	if _, err := ctx3.WriteStringLn("d"); err != nil {
		t.Fatal(err)
	}
	if err := ctx3.WriteAny(map[string]int{"x": 1}); err != nil {
		t.Fatal(err)
	}
	if _, _ = ctx3.Raw(); len(nf.b) == 0 {
		t.Fatal("writer should have content")
	}

	qctx := SetArgsQuery(context.Background(), url.Values{"k": []string{"v"}})
	hctx := SetArgsHeader(qctx, http.Header{"X-A": []string{"b"}})
	if getArgsQuery(hctx).Get("k") != "v" {
		t.Fatal("args query mismatch")
	}
	if getArgsHeader(hctx).Get("X-A") != "b" {
		t.Fatal("args header mismatch")
	}

	cl := NewClient(&ClientConfig{Host: "127.0.0.1:1"})
	cl.Close()
	if _, err := cl.CallBytes(context.Background(), "x", nil); err == nil || !errors.Is(err, errors.New("client closed")) {
		if err == nil || err.Error() != "client closed" {
			t.Fatalf("unexpected close err: %v", err)
		}
	}
}

func TestServerContextAndServeWrappers(t *testing.T) {
	s := NewServer(&Config{Ctx: context.Background()})
	if s.Context() == nil {
		t.Fatal("server context should not be nil")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		_ = s.AutoServe(ln)
	}()
	time.Sleep(20 * time.Millisecond)
	_ = s.Close()

	s2 := NewServer(&Config{Ctx: context.Background()})
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		_ = s2.ServeTLS(ln2, "not-exist-cert", "not-exist-key")
	}()
	time.Sleep(20 * time.Millisecond)
	_ = s2.Close()
}

func TestClientCallAndCallAny(t *testing.T) {
	server := NewServer(&Config{})
	defer server.Close()
	server.Set("ok", func(c *Context) error {
		return c.WriteAny(map[string]int{"v": 1})
	})
	server.Set("bad", func(c *Context) error {
		c.w.WriteHeader(http.StatusBadRequest)
		_, _ = c.WriteString("bad req")
		return nil
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go server.Serve(ln)

	cl := NewClient(&ClientConfig{Host: ln.Addr().String()})
	defer cl.Close()

	r, err := cl.Call(context.Background(), "ok", map[string]int{"a": 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()

	if _, err = cl.Call(context.Background(), "bad", nil); err == nil {
		t.Fatal("expected non-200 error")
	}
	if _, err = cl.CallBytes(context.Background(), "bad", nil); err == nil {
		t.Fatal("expected non-200 bytes error")
	}
	var out map[string]int
	if err = cl.CallAny(context.Background(), "ok", nil, &out); err != nil {
		t.Fatal(err)
	}
	if out["v"] != 1 {
		t.Fatal("unexpected CallAny output")
	}
	if err = cl.CallAny(context.Background(), "ok", nil, nil); err != nil {
		t.Fatal(err)
	}
}

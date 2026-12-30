package logger

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestSlogLoggerFormatsLevelsFanoutAndNoPanicOnError(t *testing.T) {
	l := Init("test-node")
	buf := &safeBuffer{}
	l.AddLoggerCopy(buf)
	defer l.DelLoggerCopy(buf)

	// Default level is INFO: Debug is filtered, Info & Error are emitted.
	l.Debug("hidden-debug")
	l.Info("node ready", "peerId", "p123", "port", 5202)
	// CRITICAL guarantee: Error() MUST NOT panic!
	l.Error("recoverable failure", "code", 500)
	l.Warnf("warn-%d", 42)
	l.Log("audit event")

	out := buf.String()
	if strings.Contains(out, "hidden-debug") {
		t.Fatalf("debug message should be filtered at INFO level:\n%s", out)
	}
	for _, want := range []string{"component=test-node", `msg="node ready"`, "peerId=p123", "port=5202", "level=ERROR", "code=500", "warn-42", "level=LOG"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in slog text output:\n%s", want, out)
		}
	}

	// Switch dynamically to JSON format + DEBUG level + stack trace enabled.
	jsonBuf := &safeBuffer{}
	l.DelLoggerCopy(buf)
	l.AddLoggerCopy(jsonBuf)
	defer l.DelLoggerCopy(jsonBuf)

	l.SetLoggerLevel(LogLevelDebug)
	l.SetLoggerFormat("json")
	l.SetLoggerStack(true)
	l.Debug("structured-json", "ok", true)

	line := strings.TrimSpace(jsonBuf.String())
	var rec map[string]any
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatalf("expected valid JSON slog line, err=%v line=%q", err, line)
	}
	if rec["component"] != "test-node" || rec["msg"] != "structured-json" || rec["ok"] != true || rec["stack"] == "" {
		t.Fatalf("unexpected JSON slog record: %+v", rec)
	}
	if l.Slog() == nil {
		t.Fatal("expected non-nil *slog.Logger from Slog()")
	}

	// Clone preserves shared fanout listeners with a distinct component name.
	child := l.Clone("child-worker")
	child.SetLoggerStack(false)
	childBuf := &safeBuffer{}
	child.AddLoggerCopy(childBuf)
	defer child.DelLoggerCopy(childBuf)
	child.Infof("hello %s", "world")
	if !strings.Contains(childBuf.String(), `"component":"child-worker"`) {
		t.Fatalf("expected cloned component name in output: %s", childBuf.String())
	}

	// SyncLoggerCopy cancels automatically when writer returns an error.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- l.SyncLoggerCopy(ctx, failWriter{})
	}()
	time.Sleep(20 * time.Millisecond)
	l.Info("trigger-fail-writer")
	if err := <-done; err == nil {
		t.Fatalf("expected SyncLoggerCopy to exit with error on failing writer")
	}

	// Context helpers & level parser.
	if GetLogLevel("debug") != LogLevelDebug || GetLogLevel("ERROR") != LogLevelError || GetLogLevel("unknown") != LogLevelInfo {
		t.Fatalf("unexpected GetLogLevel results")
	}
	if MustLogger(context.Background()).Level() != LogLevelOff {
		t.Fatalf("expected zero logger with LogLevelOff on empty ctx")
	}
	c := SetLogger(context.Background(), l)
	if GetLogger(c) != l {
		t.Fatalf("expected GetLogger to return bound logger")
	}

	// SprintConn handles nil and real net.Conn safely.
	if !strings.Contains(SprintConn(nil, "hi"), "nil -> nil") {
		t.Fatalf("unexpected SprintConn(nil): %s", SprintConn(nil, "hi"))
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if !strings.Contains(SprintConn(c1, "ping"), "ping") {
		t.Fatalf("unexpected SprintConn(pipe)")
	}
	if safeStack(99999) == "" {
		t.Fatalf("safeStack must handle excessive skip without panicking")
	}
}

func TestSetGlobalDefaultPropagatesLevelAndFormatToSlog(t *testing.T) {
	orig := slog.Default()
	defer slog.SetDefault(orig)

	l := Init("Nexxara_Manager")
	l.DelLoggerCopy(os.Stderr)
	buf := &safeBuffer{}
	l.AddLoggerCopy(buf)
	defer l.DelLoggerCopy(buf)

	SetGlobalDefault(l)
	slog.Debug("filtered-at-info", "component", "cluster")
	slog.Info("cluster started", "component", "cluster", "peers", 3)

	l.SetLoggerLevel(LogLevelDebug)
	l.SetLoggerFormat("json")
	slog.Debug("debug-now-visible", "component", "tunnel", "mode", "hybrid")

	out := buf.String()
	if strings.Contains(out, "filtered-at-info") {
		t.Fatalf("expected DEBUG message to be filtered before level change:\n%s", out)
	}
	if !strings.Contains(out, "component=cluster") || strings.Contains(out, "component=Nexxara_Manager") {
		t.Fatalf("expected global slog to keep subsystem component without manager label:\n%s", out)
	}
	if !strings.Contains(out, `"msg":"debug-now-visible"`) || !strings.Contains(out, `"component":"tunnel"`) {
		t.Fatalf("expected dynamic format=json & level=DEBUG to propagate to slog.Default():\n%s", out)
	}
}

func BenchmarkSlogLogger_StructuredWrite(b *testing.B) {
	l := Init("bench-node")
	l.DelLoggerCopy(os.Stderr)
	l.AddLoggerCopy(io.Discard)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Info("session established", "peerId", "peer-01", "rttMs", 12, "path", "p2p")
	}
}

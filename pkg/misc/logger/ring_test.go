package logger

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestRingBuffer_WrapDropFilterAndSubscribe(t *testing.T) {
	rb := NewRingBuffer(64)
	l := Init("test_node")
	l.DelLoggerCopy(io.Discard)
	l.SetRingBuffer(rb)
	l.SetLoggerLevel(LogLevelDebug)

	for i := 0; i < 80; i++ {
		if i%2 == 0 {
			l.Info("cluster pulse ok", "component", "cluster", "iter", i)
		} else {
			l.Warn("api slow request", "component", "api", "iter", i)
		}
	}

	snap := rb.Snapshot(Query{Tail: 200})
	if snap.Capacity != 64 || snap.TotalBuffered != 64 || snap.Dropped != 16 || snap.NextSeq != 80 {
		t.Fatalf("unexpected ring stats: %+v", snap)
	}
	if len(snap.Entries) != 64 || snap.Entries[0].Seq != 17 || snap.Entries[63].Seq != 80 {
		t.Fatalf("unexpected entry range: len=%d first=%d last=%d", len(snap.Entries), snap.Entries[0].Seq, snap.Entries[len(snap.Entries)-1].Seq)
	}

	// Filter by level=WARN, component=api, search="slow", afterSeq=70.
	filtered := rb.Snapshot(Query{
		Tail:      50,
		AfterSeq:  70,
		Level:     "warn",
		Component: "api",
		Search:    "slow",
	})
	if len(filtered.Entries) != 5 {
		t.Fatalf("expected 5 matching warn/api entries after seq 70, got %d: %+v", len(filtered.Entries), filtered.Entries)
	}
	for _, e := range filtered.Entries {
		if e.Level != "WARN" || e.Component != "api" || e.Seq <= 70 {
			t.Fatalf("entry violated filter: %+v", e)
		}
		if !strings.Contains(e.FormatText(), "level=WARN") || !strings.Contains(e.FormatText(), "component=api") {
			t.Fatalf("unexpected FormatText: %q", e.FormatText())
		}
	}

	// Subscribe replays matching tail and streams new entries with zero duplicates.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hist, ch, unsub := rb.Subscribe(ctx, Query{Tail: 2, Level: "error"})
	defer unsub()
	if len(hist) != 0 {
		t.Fatalf("expected 0 historical error entries, got %d", len(hist))
	}
	l.Slog().With("component", "engine").Log(context.Background(), slog.LevelError, "boom", "code", "E500")
	select {
	case got := <-ch:
		if got.Level != "ERROR" || got.Component != "engine" || got.Message != "boom" || got.Attrs["code"] != "E500" {
			t.Fatalf("unexpected streamed entry: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for streamed error log entry")
	}

	// Resize preserves the most recent entries cleanly.
	rb.Resize(128)
	afterResize := rb.Snapshot(Query{Tail: 200})
	if afterResize.Capacity != 128 || afterResize.TotalBuffered != 64 {
		t.Fatalf("unexpected stats after resize: %+v", afterResize)
	}
}

func BenchmarkRingBuffer_Append(b *testing.B) {
	rb := NewRingBuffer(2000)
	e := Entry{
		Time:      time.Now().UTC(),
		Level:     "INFO",
		Component: "cluster",
		Message:   "peer synced",
		Attrs:     map[string]string{"peerId": "p1"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rb.Append(e)
	}
}

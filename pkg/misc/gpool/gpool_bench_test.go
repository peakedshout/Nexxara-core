package gpool

import (
	"context"
	"testing"
	"time"
)

func BenchmarkPoolSubmitAndRun(b *testing.B) {
	p, err := New(context.Background(), Options{MaxWorkers: 8, MinWorkers: 1, QueueSize: 1024, IdleTimeout: time.Second, QueuePolicy: QueuePolicyBlock})
	if err != nil {
		b.Fatalf("New failed: %v", err)
	}
	defer p.Shutdown(2 * time.Second)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		done := make(chan struct{}, 1)
		if err := p.Submit(context.Background(), func() { done <- struct{}{} }); err != nil {
			b.Fatalf("Submit failed: %v", err)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			b.Fatal("timeout waiting task")
		}
	}
}

func BenchmarkPoolConcurrentSubmit(b *testing.B) {
	p, err := New(context.Background(), Options{MaxWorkers: 32, MinWorkers: 4, QueueSize: 65536, IdleTimeout: time.Second, QueuePolicy: QueuePolicyBlock})
	if err != nil {
		b.Fatalf("New failed: %v", err)
	}
	defer p.Shutdown(2 * time.Second)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			done := make(chan struct{}, 1)
			if err := p.Submit(context.Background(), func() { done <- struct{}{} }); err != nil {
				b.Fatalf("Submit failed: %v", err)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				b.Fatal("timeout waiting task")
			}
		}
	})
}

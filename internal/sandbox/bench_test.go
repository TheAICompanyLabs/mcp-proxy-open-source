package sandbox

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestWazeroLatencyPercentiles(t *testing.T) {
	ctx := context.Background()
	ev, err := NewEvaluator(ctx, nil)
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	defer ev.Close(ctx)

	benignPayload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"docs/README.md"}}}`)
	attackPayload := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../etc/passwd"}}}`)

	for i := 0; i < 100; i++ {
		if _, err := ev.Evaluate(ctx, benignPayload); err != nil {
			t.Fatalf("warmup: %v", err)
		}
	}

	const totalRuns = 10000
	durations := make([]time.Duration, totalRuns)
	blockedCount := 0
	allowedCount := 0

	startAll := time.Now()
	for i := 0; i < totalRuns; i++ {
		payload := benignPayload
		expectBlock := false
		if i%2 == 1 {
			payload = attackPayload
			expectBlock = true
		}
		res, err := ev.Evaluate(ctx, payload)
		if err != nil {
			t.Fatalf("Evaluate iter %d: %v", i, err)
		}
		if res.Blocked != expectBlock {
			t.Fatalf("iter %d: blocked=%v, want %v", i, res.Blocked, expectBlock)
		}
		if res.Blocked {
			blockedCount++
		} else {
			allowedCount++
		}
		durations[i] = res.Duration
	}
	wall := time.Since(startAll)

	slices.Sort(durations)
	p50 := durations[int(float64(totalRuns)*0.50)]
	p95 := durations[int(float64(totalRuns)*0.95)]
	p99 := durations[int(float64(totalRuns)*0.99)]
	maxD := durations[totalRuns-1]
	rate := float64(totalRuns) / wall.Seconds()

	fmt.Printf("\n========================================================================\n")
	fmt.Printf(" RCF v1.2.0 — WAZERO WASM SANDBOX LATENCY (0B EGRESS, CGO_ENABLED=0)\n")
	fmt.Printf("========================================================================\n")
	fmt.Printf("  Total Evaluations : %d (Allowed: %d, Blocked: %d)\n", totalRuns, allowedCount, blockedCount)
	fmt.Printf("  P50               : %v (%.4f ms)\n", p50, float64(p50.Nanoseconds())/1e6)
	fmt.Printf("  P95               : %v (%.4f ms)\n", p95, float64(p95.Nanoseconds())/1e6)
	fmt.Printf("  P99               : %v (%.4f ms)\n", p99, float64(p99.Nanoseconds())/1e6)
	fmt.Printf("  Max               : %v (%.4f ms)\n", maxD, float64(maxD.Nanoseconds())/1e6)
	fmt.Printf("  Throughput        : %.0f evals/sec (wall %v)\n", rate, wall)
	fmt.Printf("========================================================================\n")
}

func BenchmarkWazeroEvalBenign(b *testing.B) {
	ctx := context.Background()
	ev, err := NewEvaluator(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer ev.Close(ctx)
	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"docs/README.md"}}}`)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := ev.Evaluate(ctx, payload)
		if err != nil || res.Blocked {
			b.Fatalf("unexpected result: res=%+v err=%v", res, err)
		}
	}
}

func BenchmarkWazeroEvalTraversal(b *testing.B) {
	ctx := context.Background()
	ev, err := NewEvaluator(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer ev.Close(ctx)
	payload := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../etc/passwd"}}}`)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := ev.Evaluate(ctx, payload)
		if err != nil || !res.Blocked {
			b.Fatalf("unexpected result: res=%+v err=%v", res, err)
		}
	}
}

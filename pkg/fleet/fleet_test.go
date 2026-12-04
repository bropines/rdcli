package fleet

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bropines/rdcli/pkg/rdclient"
)

func targets(n int) []*rdclient.Target {
	ts := make([]*rdclient.Target, n)
	for i := range ts {
		ts[i] = &rdclient.Target{ID: fmt.Sprint(100 + i), Alias: fmt.Sprintf("pc%d", i)}
	}
	return ts
}

func statuses(rs []Result) string {
	s := ""
	for _, r := range rs {
		s += string(r.Status)[:2] + " "
	}
	return s
}

func TestRunOrderOfflineAndCallbacks(t *testing.T) {
	ts := targets(6)
	var calls atomic.Int32
	var mu sync.Mutex
	seen := map[int]bool{}
	rs := Run(context.Background(), nil, ts, map[string]bool{"102": false}, Options{Parallel: 3},
		func(ctx context.Context, tg *rdclient.Target) Result {
			calls.Add(1)
			time.Sleep(time.Duration(10-len(tg.ID)) * time.Millisecond)
			if tg.ID == "104" {
				code := 2
				return Result{Status: rdclient.StatusExitNonzero, ExitCode: &code, Output: "bad"}
			}
			return Result{Status: rdclient.StatusOK, Output: tg.ID}
		},
		func(i int, r Result) { mu.Lock(); seen[i] = true; mu.Unlock() })
	if calls.Load() != 5 || len(seen) != 6 {
		t.Fatalf("%d jobs, %d callbacks", calls.Load(), len(seen))
	}
	for i, r := range rs {
		if r.ID != ts[i].ID || r.Alias != ts[i].Alias || r.Started.IsZero() {
			t.Fatalf("result %d: %+v", i, r)
		}
	}
	if got := statuses(rs); got != "ok ok of ok ex ok " {
		t.Fatalf("statuses %s", got)
	}
}

func TestRunCanaryAndStop(t *testing.T) {
	fail := func(ctx context.Context, tg *rdclient.Target) Result {
		return Result{Status: rdclient.StatusError, Err: "no"}
	}
	ok := func(ctx context.Context, tg *rdclient.Target) Result { return Result{Status: rdclient.StatusOK} }

	rs := Run(context.Background(), nil, targets(5), map[string]bool{}, Options{Canary: 2, Parallel: 4}, fail, nil)
	if got := statuses(rs); got != "er er no no no " || NotStarted(rs) != 3 {
		t.Fatalf("canary failed: %s", got)
	}
	rs = Run(context.Background(), nil, targets(5), map[string]bool{}, Options{Canary: 2}, ok, nil)
	if NotStarted(rs) != 0 {
		t.Fatalf("canary passed: %s", statuses(rs))
	}
	// Offline canaries with SkipOffline are no failure.
	rs = Run(context.Background(), nil, targets(3), map[string]bool{"100": false}, Options{Canary: 1, SkipOffline: true}, ok, nil)
	if got := statuses(rs); got != "of ok ok " {
		t.Fatalf("offline canary: %s", got)
	}
	// One at a time, stop once more than 40% failed: after the second.
	rs = Run(context.Background(), nil, targets(5), map[string]bool{}, Options{Parallel: 1, StopOnFail: 40}, fail, nil)
	if got := statuses(rs); got != "er er er no no " {
		t.Fatalf("stop on fail: %s", got)
	}
	rs = Run(context.Background(), nil, targets(5), map[string]bool{}, Options{Parallel: 1, StopOnFail: 0.001}, fail, nil)
	if got := statuses(rs); got != "er no no no no " {
		t.Fatalf("stop at the first failure: %s", got)
	}
}

func TestRunCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, 10)
	rs := Run(ctx, nil, targets(6), map[string]bool{}, Options{Parallel: 2},
		func(ctx context.Context, tg *rdclient.Target) Result {
			started <- struct{}{}
			if len(started) == 2 {
				cancel()
			}
			<-ctx.Done()
			return Result{Status: rdclient.StatusTimeout, Err: "stopped"}
		}, nil)
	if got := statuses(rs); got != "ca ca no no no no " {
		t.Fatalf("cancel: %s", got)
	}
}

func TestLimiter(t *testing.T) {
	lim := NewLimiter(2)
	var running, peak atomic.Int32
	job := func(ctx context.Context, tg *rdclient.Target) Result {
		n := running.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(20 * time.Millisecond)
		running.Add(-1)
		return Result{Status: rdclient.StatusOK}
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			Run(context.Background(), nil, targets(4), map[string]bool{}, Options{Parallel: 4, Limiter: lim}, job, nil)
		}()
	}
	wg.Wait()
	if peak.Load() != 2 {
		t.Fatalf("peak %d jobs, want 2", peak.Load())
	}
}

func TestRunRetry(t *testing.T) {
	var mu sync.Mutex
	tries := map[string]int{}
	// 100 is reached on its third try, 101 never, 102 fails for good
	// (a command that ran), 103 succeeds at once; 104 is known offline and
	// comes online.
	job := func(ctx context.Context, tg *rdclient.Target) Result {
		mu.Lock()
		tries[tg.ID]++
		n := tries[tg.ID]
		mu.Unlock()
		switch {
		case tg.ID == "100" && n < 3, tg.ID == "101":
			return Result{Status: rdclient.StatusTimeout, Err: "no answer", Retry: true}
		case tg.ID == "102":
			return Result{Status: rdclient.StatusExitNonzero}
		}
		return Result{Status: rdclient.StatusOK}
	}
	var calls atomic.Int32
	rs := Run(context.Background(), nil, targets(5), map[string]bool{"104": false},
		Options{Retry: 2, RetryDelay: time.Millisecond, Parallel: 2}, job,
		func(i int, r Result) { calls.Add(1) })
	if got := statuses(rs); got != "ok ti ex ok ok " || calls.Load() != 5 {
		t.Fatalf("statuses %s, %d callbacks", got, calls.Load())
	}
	if rs[0].Attempts != 3 || rs[1].Attempts != 3 || rs[2].Attempts != 1 || rs[4].Attempts != 2 || tries["104"] != 1 {
		t.Fatalf("attempts %d %d %d %d, 104 dialled %d times", rs[0].Attempts, rs[1].Attempts, rs[2].Attempts, rs[4].Attempts, tries["104"])
	}
	// Without Retry nothing is repeated.
	rs = Run(context.Background(), nil, targets(2), map[string]bool{}, Options{}, job, nil)
	if rs[1].Attempts != 1 || rs[1].Status != rdclient.StatusTimeout {
		t.Fatalf("no retry: %+v", rs[1])
	}
	// A cancelled run gives up waiting and keeps the last result.
	ctx, cancel := context.WithCancel(context.Background())
	calls.Store(0)
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	start := time.Now()
	rs = Run(ctx, nil, targets(2)[1:], map[string]bool{}, Options{Retry: 5, RetryDelay: time.Hour}, job,
		func(i int, r Result) { calls.Add(1) })
	if time.Since(start) > 10*time.Second || rs[0].Status != rdclient.StatusTimeout || calls.Load() != 1 {
		t.Fatalf("cancelled retry: %+v, %d callbacks", rs[0], calls.Load())
	}
	// A device waiting for a retry is not yet a failure; once the run
	// stops, it is not tried again.
	rs = Run(context.Background(), nil, targets(3)[1:], map[string]bool{}, Options{Parallel: 1, StopOnFail: 0.001, Retry: 1, RetryDelay: time.Millisecond}, job, nil)
	if got := statuses(rs); got != "ti ex " || rs[0].Attempts != 1 {
		t.Fatalf("stop after retries: %s, %d attempts", got, rs[0].Attempts)
	}
}

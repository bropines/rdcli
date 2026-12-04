// Package fleet runs a job on many devices: a few at a time, canaries
// first, stopping once too many failed, with one result per device in the
// order given. rdcli -t and rdmcp share it.
package fleet

import (
	"context"
	"sync"
	"time"

	"github.com/bropines/rdcli/pkg/rdclient"
)

// Options say how to run.
type Options struct {
	// Parallel is how many devices are worked on at a time (default 8).
	Parallel int
	// Canary: run on the first Canary devices first, and on the rest only
	// if none of them failed.
	Canary int
	// StopOnFail: start no more devices once more than this percentage of
	// all devices failed. 0 or less: never stop; a tiny value (0.001)
	// stops at the first failure.
	StopOnFail float64
	// SkipOffline: an offline device is not a failure (for Canary and
	// StopOnFail); it still gets a result with StatusOffline.
	SkipOffline bool
	// Limiter bounds the jobs running at once across runs (a process-wide
	// limit); nil: none beyond Parallel.
	Limiter Limiter
	// Retry: a device that was not reached (offline, or a Result with
	// Retry set: see Fail) is tried again up to Retry times. Retries come in
	// rounds after the other devices are done, RetryDelay apart (default
	// 10 s). Only the final result counts for Canary and StopOnFail and is
	// passed to onResult. A command that ran and failed is never repeated.
	Retry      int
	RetryDelay time.Duration
}

// Limiter hands out slots for jobs.
type Limiter interface {
	Acquire(ctx context.Context) error
	Release()
}

// NewLimiter allows n jobs at a time.
func NewLimiter(n int) Limiter { return make(semaphore, max(n, 1)) }

type semaphore chan struct{}

func (s semaphore) Acquire(ctx context.Context) error {
	select {
	case s <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s semaphore) Release() { <-s }

// Result is what a job did on one device.
type Result struct {
	ID, Alias   string
	Status      rdclient.Status
	ExitCode    *int // set when a command ran and reported its code
	Output      string
	Truncated   bool
	OutputBytes int64
	Err         string    // what went wrong, for people
	Started     time.Time // of the last attempt
	Duration    time.Duration
	// Retry: the job did not reach the device (rdclient.Unreached), so Run
	// may try again (Options.Retry).
	Retry bool
	// Attempts counts the times the device was tried (Run sets it).
	Attempts int
}

// Fail is the Result for an error (status from rdclient.Classify; Retry
// from rdclient.Unreached).
func Fail(err error) Result {
	return Result{Status: rdclient.Classify(err), Err: err.Error(), Retry: rdclient.Unreached(err)}
}

// Job works on one device. Run fills in ID, Alias, Started and Duration.
type Job func(ctx context.Context, t *rdclient.Target) Result

// Failed reports whether a result counts as a failure for Canary and
// StopOnFail.
func (o Options) Failed(r Result) bool {
	return r.Status != rdclient.StatusOK && !(o.SkipOffline && r.Status == rdclient.StatusOffline)
}

// Run runs job on the devices and returns their results in the order of
// ts. online is what is already known about which devices are online (by
// ID); nil: Run asks c.Online first (c may be nil then: no asking). An
// offline device is not dialled. onResult, if set, is called as each
// device finishes, from several goroutines at once.
//
// Devices never started (a failed canary, StopOnFail, ctx done) get
// StatusNotStarted; a started job whose ctx was cancelled and that did not
// succeed gets StatusCancelled.
func Run(ctx context.Context, c *rdclient.Client, ts []*rdclient.Target, online map[string]bool,
	o Options, job Job, onResult func(i int, r Result)) []Result {
	if o.Parallel < 1 {
		o.Parallel = 8
	}
	results := make([]Result, len(ts))
	for i, t := range ts {
		results[i] = Result{ID: t.ID, Alias: t.Alias, Status: rdclient.StatusNotStarted}
	}
	if len(ts) == 0 {
		return results
	}
	if online == nil && c != nil {
		online, _ = c.Online(ctx, ts) // unknown on error: dial and see
	}

	if o.RetryDelay <= 0 {
		o.RetryDelay = 10 * time.Second
	}

	var mu sync.Mutex
	failed := 0
	stopped := false
	attempts := make([]int, len(ts))
	pending := map[int]bool{} // results held back for another try
	isStopped := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return stopped || ctx.Err() != nil
	}
	// settle makes results[i] final; mu is held.
	settle := func(i int) Result {
		delete(pending, i)
		r := results[i]
		if o.Failed(r) {
			failed++
			if o.StopOnFail > 0 && float64(failed)*100 > o.StopOnFail*float64(len(ts)) {
				stopped = true
			}
		}
		return r
	}
	runOne := func(i int) {
		t := ts[i]
		if o.Limiter != nil {
			if err := o.Limiter.Acquire(ctx); err != nil {
				return // not started (or the earlier result stays)
			}
			defer o.Limiter.Release()
		}
		if isStopped() {
			return
		}
		start := time.Now()
		var r Result
		if on, ok := online[t.ID]; ok && !on && attempts[i] == 0 {
			// Known offline: not dialled; a retry dials.
			r = Result{Status: rdclient.StatusOffline, Err: "the device is offline", Retry: true}
		} else {
			r = job(ctx, t)
			if ctx.Err() != nil && r.Status != rdclient.StatusOK && r.Status != rdclient.StatusExitNonzero {
				r.Status = rdclient.StatusCancelled
			}
		}
		mu.Lock()
		attempts[i]++
		r.ID, r.Alias, r.Started, r.Duration, r.Attempts = t.ID, t.Alias, start, time.Since(start), attempts[i]
		results[i] = r
		if r.Retry && r.Status != rdclient.StatusOK && attempts[i] <= o.Retry && !stopped && ctx.Err() == nil {
			pending[i] = true
			mu.Unlock()
			return
		}
		r = settle(i)
		mu.Unlock()
		if onResult != nil {
			onResult(i, r)
		}
	}
	work := func(idx []int) {
		next := make(chan int)
		var wg sync.WaitGroup
		for range min(o.Parallel, len(idx)) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range next {
					runOne(i)
				}
			}()
		}
		for _, i := range idx {
			if isStopped() {
				break
			}
			next <- i
		}
		close(next)
		wg.Wait()
	}
	// pass works on idx, then retries the unreached ones in rounds.
	pass := func(idx []int) {
		work(idx)
		for {
			mu.Lock()
			var again []int
			for _, i := range idx {
				if pending[i] {
					again = append(again, i)
				}
			}
			mu.Unlock()
			if len(again) == 0 {
				return
			}
			if !isStopped() {
				timer := time.NewTimer(o.RetryDelay)
				select {
				case <-timer.C:
				case <-ctx.Done():
				}
				timer.Stop()
			}
			if isStopped() {
				// No more tries: the last results stand.
				for _, i := range again {
					mu.Lock()
					r := settle(i)
					mu.Unlock()
					if onResult != nil {
						onResult(i, r)
					}
				}
				return
			}
			work(again)
		}
	}
	span := func(from, to int) []int {
		idx := make([]int, 0, to-from)
		for i := from; i < to; i++ {
			idx = append(idx, i)
		}
		return idx
	}
	n := min(max(o.Canary, 0), len(ts))
	if n > 0 {
		pass(span(0, n))
		mu.Lock()
		ok := failed == 0
		mu.Unlock()
		if !ok {
			return results
		}
	}
	pass(span(n, len(ts)))
	return results
}

// NotStarted counts the devices Run did not start (a failed canary, the
// failure limit, ctx), for messages after Run.
func NotStarted(results []Result) int {
	n := 0
	for _, r := range results {
		if r.Status == rdclient.StatusNotStarted {
			n++
		}
	}
	return n
}

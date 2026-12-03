package rdclient

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/bropines/rdcli/pkg/files"
	"github.com/bropines/rdcli/pkg/term"
)

// Pool keeps one terminal session and one file session per device open
// between operations, logs in again when one has ended, and closes those
// left unused for Idle. It is safe for concurrent use; file operations on
// one device run one at a time.
type Pool struct {
	// Client logs in.
	Client *Client
	// Idle closes sessions unused this long (default 5 minutes; negative:
	// never). A terminal session with an open shell is never idle.
	Idle time.Duration

	mu     sync.Mutex
	devs   map[poolKey]*poolDev
	closed bool
	stop   chan struct{}
	wg     sync.WaitGroup
}

// ErrPoolClosed: the pool was closed.
var ErrPoolClosed = errors.New("the session pool is closed")

type poolKey struct{ id, server string }

type poolDev struct {
	name string

	termMu sync.Mutex
	terms  *term.Terminals
	termAt time.Time
	busy   int // shells and commands running on terms

	filesMu sync.Mutex // also serializes file operations
	files   *files.Client
	filesAt time.Time
}

func (p *Pool) idle() time.Duration {
	if p.Idle == 0 {
		return 5 * time.Minute
	}
	return p.Idle
}

func (p *Pool) dev(t *Target) (*poolDev, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, ErrPoolClosed
	}
	if p.devs == nil {
		p.devs = map[poolKey]*poolDev{}
		if p.idle() > 0 {
			p.stop = make(chan struct{})
			p.wg.Add(1)
			go p.janitor()
		}
	}
	k := poolKey{t.ID, t.RV.IDServer}
	d := p.devs[k]
	if d == nil {
		d = &poolDev{name: t.Name()}
		p.devs[k] = d
	}
	return d, nil
}

func (p *Pool) janitor() {
	defer p.wg.Done()
	tick := time.NewTicker(min(p.idle()/4+time.Second, 30*time.Second))
	defer tick.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-tick.C:
			p.CloseIdle(p.idle())
		}
	}
}

// terminals returns the device's open terminal session, or logs in for
// one; fresh says it is new.
func (p *Pool) terminals(ctx context.Context, d *poolDev, t *Target, renew bool) (terms *term.Terminals, fresh bool, err error) {
	d.termMu.Lock()
	defer d.termMu.Unlock()
	d.termAt = time.Now()
	if d.terms != nil && !renew && !isDone(d.terms.Done()) {
		return d.terms, false, nil
	}
	if d.terms != nil {
		d.terms.Close()
		d.terms = nil
	}
	terms, err = p.Client.Terminals(ctx, t)
	if err != nil {
		return nil, false, err
	}
	if p.isClosed() {
		terms.Close()
		return nil, false, ErrPoolClosed
	}
	d.terms = terms
	return terms, true, nil
}

func (d *poolDev) use(n int) {
	d.termMu.Lock()
	d.busy += n
	d.termAt = time.Now()
	d.termMu.Unlock()
}

// Terminals returns the device's terminal session, logging in when there
// is none or it has ended. Do not Close it: the pool does.
func (p *Pool) Terminals(ctx context.Context, t *Target) (*term.Terminals, error) {
	d, err := p.dev(t)
	if err != nil {
		return nil, err
	}
	terms, _, err := p.terminals(ctx, d, t, false)
	return terms, err
}

// Run runs a command (term.Terminals.Run: through PowerShell on Windows,
// with its exit code). A kept session that turns out dead is replaced
// once; the command had not run then.
func (p *Pool) Run(ctx context.Context, t *Target, o term.ExecOptions) (term.ExecResult, error) {
	d, err := p.dev(t)
	if err != nil {
		return term.ExecResult{}, err
	}
	terms, fresh, err := p.terminals(ctx, d, t, false)
	if err != nil {
		return term.ExecResult{}, err
	}
	d.use(1)
	defer d.use(-1)
	res, err := terms.Run(ctx, o)
	if err != nil && !fresh && errors.Is(err, term.ErrNotRun) && ctx.Err() == nil {
		p.Client.infof("%s: %v; reconnecting", d.name, err)
		if terms, _, err = p.terminals(ctx, d, t, true); err != nil {
			return term.ExecResult{}, err
		}
		res, err = terms.Run(ctx, o)
	}
	return res, err
}

// Shell is a persistent shell opened through a Pool; Close it when done.
type Shell struct {
	*term.Shell
	once sync.Once
	d    *poolDev
}

// Close ends the shell and lets the pool close the session when idle.
func (s *Shell) Close() {
	s.once.Do(func() {
		s.Shell.Close()
		s.d.use(-1)
	})
}

// OpenShell starts a persistent shell (term.Terminals.OpenShell) on the
// device's terminal session; while it is open the session is kept.
func (p *Pool) OpenShell(ctx context.Context, t *Target, o term.PersistOptions) (*Shell, error) {
	d, err := p.dev(t)
	if err != nil {
		return nil, err
	}
	terms, fresh, err := p.terminals(ctx, d, t, false)
	if err != nil {
		return nil, err
	}
	sh, err := terms.OpenShell(ctx, o)
	if err != nil && !fresh && errors.Is(err, term.ErrNotRun) && ctx.Err() == nil {
		p.Client.infof("%s: %v; reconnecting", d.name, err)
		if terms, _, err = p.terminals(ctx, d, t, true); err != nil {
			return nil, err
		}
		sh, err = terms.OpenShell(ctx, o)
	}
	if err != nil {
		return nil, err
	}
	d.use(1)
	return &Shell{Shell: sh, d: d}, nil
}

// WithFiles runs fn on the device's file session, opened on first use and
// kept; file operations on one device run one at a time. A kept session
// found dead is replaced once. fn must not keep c.
func (p *Pool) WithFiles(ctx context.Context, t *Target, fn func(c *files.Client) error) error {
	d, err := p.dev(t)
	if err != nil {
		return err
	}
	d.filesMu.Lock()
	defer d.filesMu.Unlock()
	defer func() { d.filesAt = time.Now() }()
	open := func() error {
		if d.files != nil {
			d.files.Close()
			d.files = nil
		}
		c, err := p.Client.Files(ctx, t)
		if err != nil {
			return err
		}
		if p.isClosed() {
			c.Close()
			return ErrPoolClosed
		}
		d.files = c
		return nil
	}
	fresh := false
	if d.files == nil || isDone(d.files.Done()) {
		if err := open(); err != nil {
			return err
		}
		fresh = true
	}
	err = fn(d.files)
	if err != nil && !fresh && errors.Is(err, files.ErrClosed) && ctx.Err() == nil {
		p.Client.infof("%s: the file session ended; reconnecting", d.name)
		if err := open(); err != nil {
			return err
		}
		err = fn(d.files)
	}
	return err
}

// CloseIdle closes the sessions unused for idle or longer, except a
// terminal session with a shell open or a command running. The pool does
// this itself with Idle.
func (p *Pool) CloseIdle(idle time.Duration) {
	for _, d := range p.snapshot() {
		if d.termMu.TryLock() {
			if d.terms != nil && d.busy == 0 && time.Since(d.termAt) >= idle {
				p.Client.debugf("%s: closing the idle terminal session", d.name)
				d.terms.Close()
				d.terms = nil
			}
			d.termMu.Unlock()
		}
		if d.filesMu.TryLock() {
			if d.files != nil && time.Since(d.filesAt) >= idle {
				p.Client.debugf("%s: closing the idle file session", d.name)
				d.files.Close()
				d.files = nil
			}
			d.filesMu.Unlock()
		}
	}
}

func (p *Pool) snapshot() []*poolDev {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*poolDev, 0, len(p.devs))
	for _, d := range p.devs {
		out = append(out, d)
	}
	return out
}

// Close closes every session (waiting for running file operations) and
// the pool; later calls fail with ErrPoolClosed.
func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	if p.stop != nil {
		close(p.stop)
	}
	p.mu.Unlock()
	p.wg.Wait()
	for _, d := range p.snapshot() {
		d.termMu.Lock()
		if d.terms != nil {
			d.terms.Close()
			d.terms = nil
		}
		d.termMu.Unlock()
		d.filesMu.Lock()
		if d.files != nil {
			d.files.Close()
			d.files = nil
		}
		d.filesMu.Unlock()
	}
	return nil
}

func (p *Pool) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

func isDone(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

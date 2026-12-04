package rdclient

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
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
	// MaxSessions bounds the sessions kept open, terminal and file sessions
	// counted apart (0: no bound). Opening one more closes the least
	// recently used idle sessions of other devices first. Sessions in use (a
	// shell open, a command or file operation running) are not closed, so
	// the pool goes over the bound while all of them are busy.
	MaxSessions int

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
	id, server, name string

	termMu sync.Mutex // guards terms
	terms  *term.Terminals

	filesMu sync.Mutex // guards files, also serializes file operations
	files   *files.Client

	// Read without the locks (Stats, MaxSessions).
	termOpen, filesOpen atomic.Bool
	termAt, filesAt     atomic.Int64 // last use, UnixNano
	busy                atomic.Int32 // shells and commands running on terms
	logins              atomic.Int32

	errMu   sync.Mutex
	lastErr string
	errAt   time.Time
}

func (d *poolDev) setTerms(t *term.Terminals) {
	if d.terms != nil && t != d.terms {
		d.terms.Close()
	}
	d.terms = t
	d.termOpen.Store(t != nil)
}

func (d *poolDev) setFiles(c *files.Client) {
	if d.files != nil && c != d.files {
		d.files.Close()
	}
	d.files = c
	d.filesOpen.Store(c != nil)
}

func (d *poolDev) touchTerm()  { d.termAt.Store(time.Now().UnixNano()) }
func (d *poolDev) touchFiles() { d.filesAt.Store(time.Now().UnixNano()) }

// failed records an error for Stats; errors of the caller's ctx are not
// the device's.
func (d *poolDev) failed(ctx context.Context, err error) {
	if err == nil || ctx.Err() != nil {
		return
	}
	d.errMu.Lock()
	d.lastErr, d.errAt = err.Error(), time.Now()
	d.errMu.Unlock()
}

func since(ns int64) time.Duration { return time.Since(time.Unix(0, ns)) }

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
		d = &poolDev{id: t.ID, server: t.RV.IDServer, name: t.Name()}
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
// one; fresh says it is new. hold counts the caller as busy on it (before
// MaxSessions could close it).
func (p *Pool) terminals(ctx context.Context, d *poolDev, t *Target, renew, hold bool) (terms *term.Terminals, fresh bool, err error) {
	d.termMu.Lock()
	defer d.termMu.Unlock()
	d.touchTerm()
	if d.terms != nil && !renew && !isDone(d.terms.Done()) {
		if hold {
			d.busy.Add(1)
		}
		return d.terms, false, nil
	}
	d.setTerms(nil)
	terms, err = p.Client.Terminals(ctx, t)
	if err != nil {
		d.failed(ctx, err)
		return nil, false, err
	}
	if p.isClosed() {
		terms.Close()
		return nil, false, ErrPoolClosed
	}
	d.logins.Add(1)
	d.setTerms(terms)
	if hold {
		d.busy.Add(1)
	}
	p.trim(d)
	return terms, true, nil
}

func (d *poolDev) use(n int32) {
	d.busy.Add(n)
	d.touchTerm()
}

// Terminals returns the device's terminal session, logging in when there
// is none or it has ended. Do not Close it: the pool does. With
// MaxSessions the pool may close it while it is not in use; Run and
// OpenShell hold theirs.
func (p *Pool) Terminals(ctx context.Context, t *Target) (*term.Terminals, error) {
	d, err := p.dev(t)
	if err != nil {
		return nil, err
	}
	terms, _, err := p.terminals(ctx, d, t, false, false)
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
	terms, fresh, err := p.terminals(ctx, d, t, false, true)
	if err != nil {
		return term.ExecResult{}, err
	}
	defer d.use(-1)
	res, err := terms.Run(ctx, o)
	if err != nil && !fresh && errors.Is(err, term.ErrNotRun) && ctx.Err() == nil {
		p.Client.infof("%s: %v; reconnecting", d.name, err)
		if terms, _, err = p.terminals(ctx, d, t, true, false); err != nil {
			return term.ExecResult{}, err
		}
		res, err = terms.Run(ctx, o)
	}
	d.failed(ctx, err)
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
	terms, fresh, err := p.terminals(ctx, d, t, false, true)
	if err != nil {
		return nil, err
	}
	sh, err := terms.OpenShell(ctx, o)
	if err != nil && !fresh && errors.Is(err, term.ErrNotRun) && ctx.Err() == nil {
		p.Client.infof("%s: %v; reconnecting", d.name, err)
		if terms, _, err = p.terminals(ctx, d, t, true, false); err == nil {
			sh, err = terms.OpenShell(ctx, o)
		}
	}
	if err != nil {
		d.use(-1)
		d.failed(ctx, err)
		return nil, err
	}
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
	d.touchFiles()
	defer d.touchFiles()
	open := func() error {
		d.setFiles(nil)
		c, err := p.Client.Files(ctx, t)
		if err != nil {
			d.failed(ctx, err)
			return err
		}
		if p.isClosed() {
			c.Close()
			return ErrPoolClosed
		}
		d.logins.Add(1)
		d.setFiles(c)
		p.trim(d)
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
	if errors.Is(err, files.ErrClosed) {
		d.failed(ctx, err)
	}
	return err
}

// closeTerms closes d's terminal session if nothing runs on it (or force);
// it reports whether one was closed. It does not wait for a device busy
// logging in (unless wait).
func (p *Pool) closeTerms(d *poolDev, wait, force bool, why string) bool {
	if wait {
		d.termMu.Lock()
	} else if !d.termMu.TryLock() {
		return false
	}
	defer d.termMu.Unlock()
	if d.terms == nil || (!force && d.busy.Load() > 0) {
		return false
	}
	p.Client.debugf("%s: closing the terminal session (%s)", d.name, why)
	d.setTerms(nil)
	return true
}

func (p *Pool) closeFiles(d *poolDev, wait bool, why string) bool {
	if wait {
		d.filesMu.Lock()
	} else if !d.filesMu.TryLock() {
		return false // a file operation is running
	}
	defer d.filesMu.Unlock()
	if d.files == nil {
		return false
	}
	p.Client.debugf("%s: closing the file session (%s)", d.name, why)
	d.setFiles(nil)
	return true
}

// trim closes least recently used idle sessions of devices other than
// keep while more than MaxSessions are open.
func (p *Pool) trim(keep *poolDev) {
	if p.MaxSessions <= 0 {
		return
	}
	type cand struct {
		d     *poolDev
		files bool
		at    int64
	}
	var cs []cand
	n := 0
	for _, d := range p.snapshot() {
		if d.termOpen.Load() {
			n++
			if d != keep && d.busy.Load() == 0 {
				cs = append(cs, cand{d, false, d.termAt.Load()})
			}
		}
		if d.filesOpen.Load() {
			n++
			if d != keep {
				cs = append(cs, cand{d, true, d.filesAt.Load()})
			}
		}
	}
	if n <= p.MaxSessions {
		return
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].at < cs[j].at })
	for _, c := range cs {
		if n <= p.MaxSessions {
			return
		}
		closed := false
		if c.files {
			closed = p.closeFiles(c.d, false, "MaxSessions")
		} else {
			closed = p.closeTerms(c.d, false, false, "MaxSessions")
		}
		if closed {
			n--
		}
	}
}

// CloseIdle closes the sessions unused for idle or longer, except a
// terminal session with a shell open or a command running, and sessions
// that have ended. The pool does this itself with Idle.
func (p *Pool) CloseIdle(idle time.Duration) {
	for _, d := range p.snapshot() {
		if d.termOpen.Load() && since(d.termAt.Load()) >= idle {
			p.closeTerms(d, false, false, "idle")
		}
		if d.filesOpen.Load() && since(d.filesAt.Load()) >= idle {
			p.closeFiles(d, false, "idle")
		}
		if d.termMu.TryLock() {
			if d.terms != nil && isDone(d.terms.Done()) {
				d.setTerms(nil)
			}
			d.termMu.Unlock()
		}
		if d.filesMu.TryLock() {
			if d.files != nil && isDone(d.files.Done()) {
				d.setFiles(nil)
			}
			d.filesMu.Unlock()
		}
	}
}

// Evict closes a device's sessions, so that the next operation logs in
// afresh (a device that seems stuck). Commands running and shells open on
// it end with an error; a running file operation is waited for. It
// reports whether the pool had a session open for the device.
func (p *Pool) Evict(t *Target) bool {
	p.mu.Lock()
	d := p.devs[poolKey{t.ID, t.RV.IDServer}]
	p.mu.Unlock()
	if d == nil {
		return false
	}
	a := p.closeTerms(d, true, true, "evicted")
	b := p.closeFiles(d, true, "evicted")
	return a || b
}

// DeviceStats is what a Pool holds for one device.
type DeviceStats struct {
	ID, IDServer string
	Name         string // alias or ID
	// Terminal and Files: a session of that kind is open.
	Terminal, Files bool
	// Busy counts the shells open and commands running on the terminal
	// session.
	Busy int
	// TerminalUsed and FilesUsed: last use (zero: never).
	TerminalUsed, FilesUsed time.Time
	// Logins counts the sessions the pool opened for the device.
	Logins int
	// LastError is the last login or command failure ("" if none), not
	// counting the caller's own cancellations and deadlines.
	LastError   string
	LastErrorAt time.Time
}

// PoolStats is a snapshot of a Pool.
type PoolStats struct {
	// Sessions counts the open sessions (the number MaxSessions bounds).
	Sessions int
	// Devices are those the pool has worked with, by ID.
	Devices []DeviceStats
}

// Stats describes the pool's sessions.
func (p *Pool) Stats() PoolStats {
	var st PoolStats
	at := func(ns int64) time.Time {
		if ns == 0 {
			return time.Time{}
		}
		return time.Unix(0, ns)
	}
	for _, d := range p.snapshot() {
		ds := DeviceStats{ID: d.id, IDServer: d.server, Name: d.name,
			Terminal: d.termOpen.Load(), Files: d.filesOpen.Load(), Busy: int(d.busy.Load()),
			TerminalUsed: at(d.termAt.Load()), FilesUsed: at(d.filesAt.Load()), Logins: int(d.logins.Load())}
		d.errMu.Lock()
		ds.LastError, ds.LastErrorAt = d.lastErr, d.errAt
		d.errMu.Unlock()
		if ds.Terminal {
			st.Sessions++
		}
		if ds.Files {
			st.Sessions++
		}
		st.Devices = append(st.Devices, ds)
	}
	sort.Slice(st.Devices, func(i, j int) bool {
		a, b := st.Devices[i], st.Devices[j]
		return a.ID < b.ID || a.ID == b.ID && a.IDServer < b.IDServer
	})
	return st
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
		p.closeTerms(d, true, true, "pool closed")
		p.closeFiles(d, true, "pool closed")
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

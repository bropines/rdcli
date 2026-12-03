package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/files"
	"github.com/bropines/rdcli/pkg/forward"
	"github.com/bropines/rdcli/pkg/pb"
	"github.com/bropines/rdcli/pkg/term"
)

func init() {
	register("mcp", "run an MCP server on stdio, for AI agents (opt-in, see --allow)", runMCP)
}

// mcpLimits bound what one tool call may cost.
type mcpLimits struct {
	maxOutput      int
	maxRead        int64
	maxWrite       int64
	maxTransfer    int64
	execTimeout    time.Duration
	maxExecTimeout time.Duration
	idle           time.Duration
	maxForwards    int
	maxShells      int
	shellIdle      time.Duration
	legacyForward  bool
	localRoot      string // "" disables download and upload
}

// byteSize is a flag of a size in bytes, with an optional K, M or G.
type byteSize int64

func (b *byteSize) String() string { return strconv.FormatInt(int64(*b), 10) }

func (b *byteSize) Set(s string) error {
	n, err := parseByteSize(s)
	if err != nil {
		return err
	}
	*b = byteSize(n)
	return nil
}

func parseByteSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.TrimSuffix(strings.TrimSuffix(s, "B"), "I")
	mul := int64(1)
	if s != "" {
		switch s[len(s)-1] {
		case 'K':
			mul = 1 << 10
		case 'M':
			mul = 1 << 20
		case 'G':
			mul = 1 << 30
		}
		if mul > 1 {
			s = s[:len(s)-1]
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("bad size %q (e.g. 512K, 10M)", s)
	}
	return n * mul, nil
}

func runMCP(ctx context.Context, args []string) error {
	fs := newFlagSet("mcp", "--allow DEVICE[=exec,write,forward] [--allow ...] [flags]")
	var cf connFlags
	cf.register(fs, false)
	var allow multiFlag
	fs.Var(&allow, "allow", `device the agent may use: id, alias or "*", read-only unless =exec,write,forward or =all follows (repeatable)`)
	lim := mcpLimits{}
	maxOutput, maxRead, maxWrite, maxTransfer := byteSize(256<<10), byteSize(1<<20), byteSize(10<<20), byteSize(1<<30)
	fs.Var(&maxOutput, "max-output", "output kept of one command (start and end)")
	fs.Var(&maxRead, "max-read", "largest file read_file returns")
	fs.Var(&maxWrite, "max-write", "largest file write_file sends")
	fs.Var(&maxTransfer, "max-transfer", "most bytes one download or upload copies")
	fs.DurationVar(&lim.execTimeout, "exec-timeout", 60*time.Second, "default time limit of a command")
	fs.DurationVar(&lim.maxExecTimeout, "max-exec-timeout", 10*time.Minute, "largest time limit a command may ask for")
	fs.DurationVar(&lim.idle, "idle", 5*time.Minute, "close a device's sessions after this long unused")
	fs.IntVar(&lim.maxForwards, "max-forwards", 8, "port forwards open at a time on one device")
	fs.IntVar(&lim.maxShells, "max-shells", 8, "shell sessions open at a time on one device")
	fs.DurationVar(&lim.shellIdle, "shell-idle", 30*time.Minute, "close a shell session after this long unused")
	fs.BoolVar(&lim.legacyForward, "allow-legacy-forward", false, "allow forwarding to devices without multiplexing (NOT encrypted after login)")
	fs.StringVar(&lim.localRoot, "local-root", "", "local folder that download and upload may use (default: no download/upload tools)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		fs.Usage()
		return usagef("mcp takes no arguments")
	}
	lim.maxOutput, lim.maxRead, lim.maxWrite, lim.maxTransfer = int(maxOutput), int64(maxRead), int64(maxWrite), int64(maxTransfer)
	if lim.execTimeout <= 0 || lim.maxExecTimeout < lim.execTimeout {
		return usagef("--exec-timeout must be positive and at most --max-exec-timeout")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	pol, err := parseAllow(allow, cfg)
	if err != nil {
		return usagef("%v", err)
	}
	if lim.localRoot != "" {
		if lim.localRoot, err = localRootDir(lim.localRoot); err != nil {
			return usagef("--local-root: %v", err)
		}
	}
	s := newMCPServer(ctx, cf, pol, lim)
	defer s.close()
	s.logf("allowed: %s", pol.describe())
	if pol.empty() {
		s.logf("warning: no device is allowed; start rdcli mcp with --allow <device>")
	}
	err = s.server().Run(ctx, &mcp.StdioTransport{})
	if errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return nil
	}
	return err
}

// mcpServer is the state of rdcli mcp: the policy and the sessions kept
// open between tool calls.
type mcpServer struct {
	ctx    context.Context // the server's lifetime: forwards live in it
	cancel context.CancelFunc
	cf     connFlags
	policy *mcpPolicy
	lim    mcpLimits
	logw   io.Writer // the audit log: stderr

	mu        sync.Mutex
	devices   map[string]*mcpDevice
	forwards  map[string]*mcpForward
	nextFwd   int
	shells    map[string]*mcpShell
	nextShell int
	wg        sync.WaitGroup
}

func newMCPServer(ctx context.Context, cf connFlags, pol *mcpPolicy, lim mcpLimits) *mcpServer {
	ctx, cancel := context.WithCancel(ctx)
	cf.prompter = mcpPrompter{logf: cf.logf}
	cf.passwordStdin = false // stdin carries the protocol
	s := &mcpServer{ctx: ctx, cancel: cancel, cf: cf, policy: pol, lim: lim, logw: os.Stderr,
		devices: map[string]*mcpDevice{}, forwards: map[string]*mcpForward{}, shells: map[string]*mcpShell{}}
	s.wg.Add(1)
	go s.janitor()
	return s
}

func (s *mcpServer) logf(format string, a ...any) {
	fmt.Fprint(s.logw, "rdcli mcp: "+term.Sanitize(fmt.Sprintf(format, a...))+"\n")
}

// close ends every session and forward.
func (s *mcpServer) close() {
	s.cancel()
	s.mu.Lock()
	devs := make([]*mcpDevice, 0, len(s.devices))
	for _, d := range s.devices {
		devs = append(devs, d)
	}
	shells := make([]*mcpShell, 0, len(s.shells))
	for _, m := range s.shells {
		shells = append(shells, m)
	}
	fwds := make([]*mcpForward, 0, len(s.forwards))
	for _, f := range s.forwards {
		fwds = append(fwds, f)
	}
	s.mu.Unlock()
	for _, m := range shells {
		s.dropShell(m)
	}
	for _, f := range fwds {
		f.stop()
	}
	for _, d := range devs {
		d.closeAll()
	}
	s.wg.Wait()
}

// janitor closes sessions left unused for lim.idle.
func (s *mcpServer) janitor() {
	defer s.wg.Done()
	tick := time.NewTicker(min(s.lim.idle/4+time.Second, 30*time.Second))
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		}
		s.mu.Lock()
		devs := make([]*mcpDevice, 0, len(s.devices))
		for _, d := range s.devices {
			devs = append(devs, d)
		}
		s.mu.Unlock()
		s.closeIdleShells()
		for _, d := range devs {
			d.closeIdle(s.lim.idle)
		}
	}
}

// device checks the policy and returns the device's state.
func (s *mcpServer) device(arg string, c capability) (*mcpDevice, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return nil, errors.New("no device given")
	}
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	id, _ := cfg.ResolvePeer(arg)
	if err := s.policy.check(id, c); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[id]
	if d == nil {
		d = &mcpDevice{srv: s, id: id}
		s.devices[id] = d
	}
	return d, nil
}

// mcpPrompter stands in for the terminal: rdcli mcp has none, and never
// takes a password from the agent.
type mcpPrompter struct{ logf func(string, ...any) }

func (mcpPrompter) Password(bool) (string, error) {
	return "", errors.New("the device needs a password, and rdcli mcp takes none from the agent: set RDCLI_PASSWORD for rdcli mcp, remember it once with an rdcli command and --remember, or keep it in the address book")
}

func (mcpPrompter) TwoFactor(bool) (string, error) {
	return "", errors.New("the device asks for a 2FA code, which rdcli mcp cannot enter")
}

func (p mcpPrompter) Status(msg string) { p.logf("%s", msg) }

// CanRetry: no second password attempt.
func (mcpPrompter) CanRetry() bool { return false }

// mcpDevice holds what is open on one device.
type mcpDevice struct {
	srv *mcpServer
	id  string

	tmu sync.Mutex
	t   *target

	termMu sync.Mutex
	terms  *term.Terminals
	termAt time.Time // last use
	shells int       // open shell sessions on terms

	filesMu sync.Mutex // also serializes file operations
	files   *files.Client
	filesUp func()
	filesAt time.Time
}

// target resolves the server and the password sources once; the hash that
// logs in is reused for later logins (target.connect).
func (d *mcpDevice) target(ctx context.Context) (*target, error) {
	d.tmu.Lock()
	defer d.tmu.Unlock()
	if d.t != nil {
		return d.t, nil
	}
	cf := d.srv.cf
	t, err := cf.resolve(d.id)
	if err != nil {
		return nil, err
	}
	if err := t.secrets(ctx); err != nil {
		return nil, err
	}
	d.t = t
	return t, nil
}

// connectCtx bounds a login: a click at the device may take a while.
func (d *mcpDevice) connectCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	limit := 45 * time.Second
	if d.srv.cf.approval {
		limit = 150 * time.Second
	}
	return context.WithTimeout(ctx, limit)
}

// terminals returns the open terminal session, or logs in for one.
func (d *mcpDevice) terminals(ctx context.Context, fresh bool) (*term.Terminals, bool, error) {
	d.termMu.Lock()
	defer d.termMu.Unlock()
	d.termAt = time.Now()
	if d.terms != nil && !fresh {
		select {
		case <-d.terms.Done():
		default:
			return d.terms, false, nil
		}
	}
	if d.terms != nil {
		d.terms.Close()
		d.terms = nil
	}
	t, err := d.target(ctx)
	if err != nil {
		return nil, false, err
	}
	cctx, cancel := d.connectCtx(ctx)
	defer cancel()
	sess, err := t.connect(cctx, pb.ConnType_TERMINAL, term.LoginFields(term.ShellOptions{}, "", ""), term.LoginErrorCode)
	if err != nil {
		return nil, false, err
	}
	d.terms = term.NewTerminals(sess)
	return d.terms, true, nil
}

// exec runs a command; a reused session that cannot open a terminal is
// replaced once (the command did not run then).
func (d *mcpDevice) exec(ctx context.Context, o term.ExecOptions) (term.ExecResult, bool, error) {
	terms, fresh, err := d.terminals(ctx, false)
	if err != nil {
		return term.ExecResult{}, false, err
	}
	if terms.Windows() && !o.Raw {
		// The console's screen is no output: a PowerShell session with
		// markers gives the command's own output and its exit status.
		if res, err := d.execInShell(ctx, o); !errors.Is(err, errNoShell) {
			return res, true, err
		}
	}
	res, err := terms.Exec(ctx, o)
	if err != nil && !fresh && errors.Is(err, term.ErrNotRun) && ctx.Err() == nil {
		d.srv.logf("%s: %v; reconnecting", d.id, err)
		if terms, _, err = d.terminals(ctx, true); err != nil {
			return term.ExecResult{}, false, err
		}
		res, err = terms.Exec(ctx, o)
	}
	d.termMu.Lock()
	d.termAt = time.Now()
	d.termMu.Unlock()
	return res, terms.Windows(), err
}

var errNoShell = errors.New("no shell session")

// execInShell runs one command in a shell opened for it.
func (d *mcpDevice) execInShell(ctx context.Context, o term.ExecOptions) (term.ExecResult, error) {
	sh, err := d.openShell(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return term.ExecResult{}, err
		}
		d.srv.logf("%s: %v; typing the command as is", d.id, err)
		return term.ExecResult{}, errNoShell
	}
	defer d.closeShell(sh)
	res, err := sh.Run(ctx, o.Command)
	out := term.ExecResult{Output: res.Output, Truncated: res.Truncated, OutputBytes: int64(len(res.Output)),
		ExitCode: res.ExitCode, ExitKnown: !res.Running && err == nil, TimedOut: res.Running}
	return out, err
}

// withFiles runs fn on the device's file session, opened on first use and
// kept. A session found dead is replaced once.
func (d *mcpDevice) withFiles(ctx context.Context, fn func(*files.Client) error) error {
	d.filesMu.Lock()
	defer d.filesMu.Unlock()
	defer func() { d.filesAt = time.Now() }()
	open := func() error {
		if d.files != nil {
			d.filesUp()
			d.files, d.filesUp = nil, nil
		}
		t, err := d.target(ctx)
		if err != nil {
			return err
		}
		cctx, cancel := d.connectCtx(ctx)
		defer cancel()
		c, done, err := openFiles(cctx, t, true)
		if err != nil {
			return err
		}
		d.files, d.filesUp = c, done
		return nil
	}
	fresh := false
	if d.files == nil || isClosed(d.files.Done()) {
		if err := open(); err != nil {
			return err
		}
		fresh = true
	}
	err := fn(d.files)
	if err != nil && !fresh && errors.Is(err, files.ErrClosed) && ctx.Err() == nil {
		d.srv.logf("%s: the file session ended; reconnecting", d.id)
		if err := open(); err != nil {
			return err
		}
		err = fn(d.files)
	}
	return err
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (d *mcpDevice) closeIdle(idle time.Duration) {
	if d.termMu.TryLock() {
		if d.terms != nil && d.shells == 0 && time.Since(d.termAt) > idle {
			d.srv.logf("%s: closing the idle terminal session", d.id)
			d.terms.Close()
			d.terms = nil
		}
		d.termMu.Unlock()
	}
	if d.filesMu.TryLock() {
		if d.files != nil && time.Since(d.filesAt) > idle {
			d.srv.logf("%s: closing the idle file session", d.id)
			d.filesUp()
			d.files, d.filesUp = nil, nil
		}
		d.filesMu.Unlock()
	}
}

func (d *mcpDevice) closeAll() {
	d.termMu.Lock()
	if d.terms != nil {
		d.terms.Close()
		d.terms = nil
	}
	d.termMu.Unlock()
	d.filesMu.Lock()
	if d.files != nil {
		d.filesUp()
		d.files, d.filesUp = nil, nil
	}
	d.filesMu.Unlock()
}

// mcpForward is a port forward opened by forward_open.
type mcpForward struct {
	ID      string `json:"id"`
	Device  string `json:"device"`
	Local   string `json:"local_address"`
	Target  string `json:"target"`
	Legacy  bool   `json:"unencrypted_legacy_mode,omitempty"`
	Opened  string `json:"opened" jsonschema:"RFC 3339"`
	seq     int
	cancel  context.CancelFunc
	done    chan struct{}
	mapping *forward.Mapping
}

func (f *mcpForward) stop() {
	f.cancel()
	<-f.done
	f.mapping.Close()
}

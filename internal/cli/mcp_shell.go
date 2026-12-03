package cli

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdcli/pkg/term"
)

// mcpShell is a shell kept open between tool calls (shell_open).
type mcpShell struct {
	id     string
	seq    int
	dev    *mcpDevice
	sh     *term.Shell
	opened time.Time

	mu      sync.Mutex // one call at a time
	lastUse time.Time
}

// openShell starts a shell on the device's terminal session, logging in
// if needed; a dead session is replaced once.
func (d *mcpDevice) openShell(ctx context.Context) (*term.Shell, error) {
	o := term.PersistOptions{MaxOutput: d.srv.lim.maxOutput}
	terms, fresh, err := d.terminals(ctx, false)
	if err != nil {
		return nil, err
	}
	sh, err := terms.OpenShell(ctx, o)
	if err != nil && !fresh && errors.Is(err, term.ErrNotRun) && ctx.Err() == nil {
		d.srv.logf("%s: %v; reconnecting", d.id, err)
		if terms, _, err = d.terminals(ctx, true); err != nil {
			return nil, err
		}
		sh, err = terms.OpenShell(ctx, o)
	}
	if err != nil {
		return nil, err
	}
	d.termMu.Lock()
	d.shells++
	d.termAt = time.Now()
	d.termMu.Unlock()
	return sh, nil
}

func (d *mcpDevice) closeShell(sh *term.Shell) {
	sh.Close()
	d.termMu.Lock()
	d.shells--
	d.termAt = time.Now()
	d.termMu.Unlock()
}

func (s *mcpServer) shell(id string) (*mcpShell, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh := s.shells[id]
	if sh == nil {
		return nil, fmt.Errorf("no shell session %q (shell_list shows the open ones; shell_open starts one)", id)
	}
	return sh, nil
}

func (s *mcpServer) dropShell(m *mcpShell) {
	s.mu.Lock()
	delete(s.shells, m.id)
	s.mu.Unlock()
	m.dev.closeShell(m.sh)
}

// closeIdleShells closes shells unused for lim.shellIdle.
func (s *mcpServer) closeIdleShells() {
	s.mu.Lock()
	var idle []*mcpShell
	for _, m := range s.shells {
		if m.mu.TryLock() {
			if time.Since(m.lastUse) > s.lim.shellIdle {
				idle = append(idle, m)
			}
			m.mu.Unlock()
		}
	}
	s.mu.Unlock()
	for _, m := range idle {
		s.logf("%s: closing the shell idle for %s", m.id, s.lim.shellIdle)
		s.dropShell(m)
	}
}

type shellOpenIn struct {
	Device deviceRef `json:"device"`
}

type shellInfo struct {
	Session  string `json:"session"`
	Device   string `json:"device"`
	Shell    string `json:"shell" jsonschema:"posix, zsh or powershell"`
	Cwd      string `json:"cwd" jsonschema:"working folder when the shell started"`
	Opened   string `json:"opened" jsonschema:"RFC 3339"`
	LastUsed string `json:"last_used,omitempty" jsonschema:"RFC 3339"`
	Running  bool   `json:"running,omitempty" jsonschema:"a command is still running"`
	seq      int
}

func (m *mcpShell) info() shellInfo {
	return shellInfo{Session: m.id, Device: m.dev.id, Shell: string(m.sh.Kind()), Cwd: term.Sanitize(m.sh.Cwd()),
		Opened: m.opened.UTC().Format(time.RFC3339), LastUsed: m.lastUse.UTC().Format(time.RFC3339), Running: m.sh.Running(), seq: m.seq}
}

func (s *mcpServer) toolShellOpen(ctx context.Context, _ *mcp.CallToolRequest, in shellOpenIn) (*mcp.CallToolResult, shellInfo, error) {
	d, err := s.device(string(in.Device), capExec)
	if err != nil {
		return nil, shellInfo{}, err
	}
	s.mu.Lock()
	n := 0
	for _, m := range s.shells {
		if m.dev == d {
			n++
		}
	}
	s.mu.Unlock()
	if n >= s.lim.maxShells {
		return nil, shellInfo{}, fmt.Errorf("%d shells are open on %s, the most this server allows per device (--max-shells); close one first", n, d.id)
	}
	s.logf("shell_open %s", d.id)
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	sh, err := d.openShell(cctx)
	if err != nil {
		return nil, shellInfo{}, toolErr(err)
	}
	now := time.Now()
	s.mu.Lock()
	s.nextShell++
	m := &mcpShell{id: "sh-" + strconv.Itoa(s.nextShell), seq: s.nextShell, dev: d, sh: sh, opened: now, lastUse: now}
	s.shells[m.id] = m
	s.mu.Unlock()
	s.logf("%s: %s shell on %s in %s", m.id, sh.Kind(), d.id, sh.Cwd())
	return nil, m.info(), nil
}

type shellOut struct {
	Output    string `json:"output"`
	ExitCode  *int   `json:"exit_code" jsonschema:"exit status of the command; null while it runs or when none ran"`
	Running   bool   `json:"running,omitempty" jsonschema:"the command is still running: shell_read waits for the rest, shell_send can interrupt it"`
	Truncated bool   `json:"truncated,omitempty"`
	Ended     bool   `json:"ended,omitempty" jsonschema:"the shell is gone (exit or lost connection); open a new one"`
	Note      string `json:"note,omitempty"`
}

func (s *mcpServer) shellResult(m *mcpShell, res term.ShellResult, err error, finished bool) (shellOut, error) {
	out := shellOut{Output: res.Output, Running: res.Running, Truncated: res.Truncated, Ended: res.Ended}
	if finished && !res.Running && !res.Ended && err == nil {
		code := res.ExitCode
		out.ExitCode = &code
	}
	switch {
	case errors.Is(err, term.ErrShellEnded):
		out.Ended = true
		out.Note = term.Sanitize(strings.TrimPrefix(err.Error(), term.ErrShellEnded.Error()+": "))
		s.dropShell(m)
		return out, nil
	case errors.Is(err, term.ErrBusy):
		return out, errors.New("a command is still running in this shell: shell_read waits for it, shell_send with \"\\u0003\" interrupts it")
	case err != nil:
		return out, toolErr(err)
	}
	if res.Running {
		out.Note = "the command is still running"
	}
	return out, nil
}

type shellExecIn struct {
	Session string `json:"session" jsonschema:"id from shell_open"`
	Command string `json:"command" jsonschema:"command line, run in the shell as typed there"`
	Timeout int    `json:"timeout_seconds,omitempty" jsonschema:"how long to wait for the command (default set by the server); it goes on running after that"`
}

func (s *mcpServer) toolShellExec(ctx context.Context, _ *mcp.CallToolRequest, in shellExecIn) (*mcp.CallToolResult, shellOut, error) {
	m, err := s.shell(in.Session)
	if err != nil {
		return nil, shellOut{}, err
	}
	if err := s.policy.check(m.dev.id, capExec); err != nil {
		return nil, shellOut{}, err
	}
	if strings.TrimSpace(in.Command) == "" {
		return nil, shellOut{}, errors.New("empty command")
	}
	timeout, err := s.timeout(in.Timeout)
	if err != nil {
		return nil, shellOut{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastUse = time.Now()
	s.logf("shell_exec %s on %s (timeout %s): %q", m.id, m.dev.id, timeout, in.Command)
	ectx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := m.sh.Run(ectx, in.Command)
	m.lastUse = time.Now()
	out, err := s.shellResult(m, res, err, true)
	if out.Running {
		out.Note = fmt.Sprintf("the command did not finish within %s and is still running: shell_read waits for the rest, shell_send with \"\\u0003\" interrupts it", timeout)
	}
	return nil, out, err
}

type shellReadIn struct {
	Session string `json:"session" jsonschema:"id from shell_open"`
	Wait    int    `json:"wait_seconds,omitempty" jsonschema:"how long to wait for the running command, or for output (default 10)"`
}

func (s *mcpServer) toolShellRead(ctx context.Context, _ *mcp.CallToolRequest, in shellReadIn) (*mcp.CallToolResult, shellOut, error) {
	m, err := s.shell(in.Session)
	if err != nil {
		return nil, shellOut{}, err
	}
	wait := 10 * time.Second
	if in.Wait > 0 {
		wait = time.Duration(in.Wait) * time.Second
	}
	if wait > s.lim.maxExecTimeout {
		return nil, shellOut{}, fmt.Errorf("wait_seconds is above the %s this server allows (--max-exec-timeout)", s.lim.maxExecTimeout)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastUse = time.Now()
	wasRunning := m.sh.Running()
	res, err := m.sh.Read(ctx, wait)
	m.lastUse = time.Now()
	out, err := s.shellResult(m, res, err, wasRunning)
	return nil, out, err
}

type shellSendIn struct {
	Session string `json:"session" jsonschema:"id from shell_open"`
	Input   string `json:"input" jsonschema:"keys to type, as is: end a line with \\n; \\u0003 is Ctrl+C (it also gives up waiting for the running command), \\u0004 Ctrl+D"`
	Wait    int    `json:"wait_seconds,omitempty" jsonschema:"how long to collect the answer (default 2)"`
}

func (s *mcpServer) toolShellSend(ctx context.Context, _ *mcp.CallToolRequest, in shellSendIn) (*mcp.CallToolResult, shellOut, error) {
	m, err := s.shell(in.Session)
	if err != nil {
		return nil, shellOut{}, err
	}
	if err := s.policy.check(m.dev.id, capExec); err != nil {
		return nil, shellOut{}, err
	}
	if in.Input == "" {
		return nil, shellOut{}, errors.New("empty input")
	}
	wait := 2 * time.Second
	if in.Wait > 0 {
		wait = time.Duration(in.Wait) * time.Second
	}
	if wait > s.lim.maxExecTimeout {
		return nil, shellOut{}, fmt.Errorf("wait_seconds is above the %s this server allows (--max-exec-timeout)", s.lim.maxExecTimeout)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastUse = time.Now()
	s.logf("shell_send %s on %s: %q", m.id, m.dev.id, in.Input)
	wasRunning := m.sh.Running() && !strings.ContainsRune(in.Input, 3)
	res, err := m.sh.Send(ctx, in.Input, wait)
	m.lastUse = time.Now()
	out, err := s.shellResult(m, res, err, wasRunning)
	return nil, out, err
}

type shellListIn struct{}

type shellListOut struct {
	Sessions []shellInfo `json:"sessions"`
}

func (s *mcpServer) toolShellList(ctx context.Context, _ *mcp.CallToolRequest, _ shellListIn) (*mcp.CallToolResult, shellListOut, error) {
	s.mu.Lock()
	shells := make([]*mcpShell, 0, len(s.shells))
	for _, m := range s.shells {
		shells = append(shells, m)
	}
	s.mu.Unlock()
	out := shellListOut{Sessions: []shellInfo{}}
	for _, m := range shells {
		if ended, _ := m.sh.Ended(); ended {
			s.dropShell(m)
			continue
		}
		out.Sessions = append(out.Sessions, m.info())
	}
	sort.Slice(out.Sessions, func(i, j int) bool { return out.Sessions[i].seq < out.Sessions[j].seq })
	return nil, out, nil
}

type shellCloseIn struct {
	Session string `json:"session" jsonschema:"id from shell_open"`
}

type shellCloseOut struct {
	Closed bool `json:"closed"`
}

func (s *mcpServer) toolShellClose(ctx context.Context, _ *mcp.CallToolRequest, in shellCloseIn) (*mcp.CallToolResult, shellCloseOut, error) {
	m, err := s.shell(in.Session)
	if err != nil {
		return nil, shellCloseOut{}, err
	}
	s.logf("shell_close %s", m.id)
	s.dropShell(m)
	return nil, shellCloseOut{Closed: true}, nil
}

// timeout picks a command's time limit.
func (s *mcpServer) timeout(seconds int) (time.Duration, error) {
	if seconds <= 0 {
		return s.lim.execTimeout, nil
	}
	t := time.Duration(seconds) * time.Second
	if t > s.lim.maxExecTimeout {
		return 0, fmt.Errorf("timeout_seconds is above the %s this server allows (--max-exec-timeout)", s.lim.maxExecTimeout)
	}
	return t, nil
}

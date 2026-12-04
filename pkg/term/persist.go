package term

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bropines/rdcli/pkg/pb"
)

// A Shell is one long-lived shell on the device, in a terminal of a
// Terminals session: commands run in it one after another and share its
// state (working folder, variables), as over ssh. Each command is typed
// with markers around it, so its output and exit status are told apart
// from prompts and echo:
//
//   - POSIX shells: the command goes in base64 and runs through eval in
//     the shell itself (not a subshell), with stdin from /dev/null; zsh
//     wraps it in "always" so that an error inside still prints the end
//     marker;
//   - PowerShell (Windows): Invoke-Expression in the current scope, the
//     status from $LASTEXITCODE and the error list.
//
// cmd.exe is not supported (RustDesk picks PowerShell whenever it exists).

// ShellKind is the shell a Shell found on the device.
type ShellKind string

const (
	ShellPOSIX      ShellKind = "posix"
	ShellZsh        ShellKind = "zsh"
	ShellPowerShell ShellKind = "powershell"
)

var (
	// ErrBusy: a command started earlier has not finished.
	ErrBusy = errors.New("a command is still running in this shell")
	// ErrShellEnded: the shell exited or its session is gone.
	ErrShellEnded = errors.New("the shell has ended")
)

// PersistOptions configures OpenShell.
type PersistOptions struct {
	// MaxOutput bounds the output kept per command or read (default 256 KiB).
	MaxOutput int
	// Cols and Rows size the terminal (default 400x50: wide, so that a
	// Windows console wraps few lines).
	Cols, Rows int
	// ReadyTimeout bounds the wait for the shell to start (default 30 s).
	ReadyTimeout time.Duration
}

// Shell is a long-lived shell (see the package comment above).
type Shell struct {
	t    *Terminals
	id   int32
	sub  *termSub
	kind ShellKind
	cwd  string
	o    PersistOptions

	mu      sync.Mutex
	changed chan struct{} // closed and replaced on every change
	idle    *capBuffer    // output outside commands
	cur     *shellRun
	n       int
	ended   bool
	endMsg  string
	stop    chan struct{}
}

type shellRun struct {
	begin, endPre, endSuf []byte
	hold                  []byte
	started, skipEOL      bool
	out                   *capBuffer
	done                  bool
	code                  int
}

// ShellResult is what Run and Read report.
type ShellResult struct {
	// Output is new output: of the command (Run, Read while one runs) or
	// whatever the shell printed (Read, Send otherwise). Control sequences
	// are removed.
	Output    string
	Truncated bool
	// Running: the command has not finished yet (Run timed out); Read
	// waits for the rest.
	Running bool
	// ExitCode of the command, when it finished.
	ExitCode int
	// Ended: the shell itself is gone (exit, lost connection).
	Ended bool
}

// OpenShell starts a shell in a new terminal and waits until it answers.
func (t *Terminals) OpenShell(ctx context.Context, o PersistOptions) (*Shell, error) {
	if o.MaxOutput <= 0 {
		o.MaxOutput = 256 << 10
	}
	if o.Cols <= 0 || o.Rows <= 0 {
		o.Cols, o.Rows = 400, 50
	}
	if o.ReadyTimeout <= 0 {
		o.ReadyTimeout = 30 * time.Second
	}
	select {
	case <-t.dead:
		return nil, fmt.Errorf("%w: the session is gone: %v", ErrNotRun, t.Err())
	default:
	}
	t.mu.Lock()
	id := t.next
	t.next++
	sub := newTermSub(256)
	t.subs[id] = sub
	t.mu.Unlock()
	sh := &Shell{t: t, id: id, sub: sub, o: o, changed: make(chan struct{}),
		idle: &capBuffer{max: 4 * o.MaxOutput}, stop: make(chan struct{})}
	if t.windows {
		sh.kind = ShellPowerShell
	}
	if err := sh.action(&pb.TerminalAction{Union: &pb.TerminalAction_Open{Open: &pb.OpenTerminal{
		TerminalId: id, Rows: uint32(o.Rows), Cols: uint32(o.Cols),
	}}}); err != nil {
		sh.release()
		return nil, fmt.Errorf("%w: %v", ErrNotRun, err)
	}
	// The terminal opens, then the shell prints its prompt; the probe
	// answers once the shell reads input.
	opened := make(chan error, 1)
	go sh.readLoop(opened)
	select {
	case err := <-opened:
		if err != nil {
			sh.release()
			return nil, err
		}
	case <-ctx.Done():
		sh.Close()
		return nil, ctx.Err()
	}
	if err := sh.probe(ctx); err != nil {
		sh.Close()
		return nil, err
	}
	return sh, nil
}

func (sh *Shell) action(a *pb.TerminalAction) error {
	return sh.t.s.Send(&pb.Message{Union: &pb.Message_TerminalAction{TerminalAction: a}})
}

func (sh *Shell) release() {
	sh.t.mu.Lock()
	delete(sh.t.subs, sh.id)
	sh.t.mu.Unlock()
	select {
	case <-sh.sub.gone:
	default:
		close(sh.sub.gone)
	}
}

// broadcast wakes the waiters; sh.mu is held.
func (sh *Shell) broadcast() {
	close(sh.changed)
	sh.changed = make(chan struct{})
}

func (sh *Shell) end(msg string) {
	if !sh.ended {
		sh.ended, sh.endMsg = true, msg
		sh.broadcast()
	}
}

func (sh *Shell) readLoop(opened chan<- error) {
	openWait := time.NewTimer(openTimeout)
	defer openWait.Stop()
	isOpen := false
	for {
		var ev event
		select {
		case ev = <-sh.sub.ch:
		case <-sh.t.dead:
			sh.mu.Lock()
			sh.end(fmt.Sprintf("the connection to the device ended: %v", sh.t.Err()))
			sh.mu.Unlock()
			if !isOpen {
				opened <- fmt.Errorf("%w: the session is gone", ErrNotRun)
			}
			return
		case <-sh.stop:
			return
		case <-openWait.C:
			if !isOpen {
				opened <- fmt.Errorf("%w: the device did not open a terminal", ErrNotRun)
				return
			}
			continue
		}
		sh.mu.Lock()
		switch {
		case ev.opened != nil:
			if !isOpen {
				isOpen = true
				if !ev.opened.GetSuccess() {
					msg := ev.opened.GetMessage()
					if msg == "" {
						msg = "the device could not open a terminal"
					}
					sh.mu.Unlock()
					opened <- fmt.Errorf("%w: %s", ErrNotRun, msg)
					return
				}
				opened <- nil
			}
		case ev.data != nil:
			if r := sh.cur; r != nil && !r.done {
				if left := r.feed(ev.data); r.done {
					sh.idle.Write(left)
				}
			} else {
				sh.idle.Write(ev.data)
			}
			sh.broadcast()
		case ev.err != nil:
			sh.idle.Write([]byte("\n[" + ev.err.Error() + "]\n"))
			sh.broadcast()
		case ev.exit != nil:
			sh.end(fmt.Sprintf("the shell exited with status %d", *ev.exit))
			sh.mu.Unlock()
			if !isOpen {
				opened <- fmt.Errorf("%w: the terminal closed at once", ErrNotRun)
			}
			return
		}
		sh.mu.Unlock()
	}
}

// feed takes terminal output while the command runs; once its end marker
// is seen, it returns what followed.
func (r *shellRun) feed(p []byte) []byte {
	r.hold = append(r.hold, p...)
	if !r.started {
		i := bytes.Index(r.hold, r.begin)
		if i < 0 {
			if n := len(r.hold) - len(r.begin); n > 0 {
				r.hold = append([]byte(nil), r.hold[n:]...)
			}
			return nil
		}
		r.hold = r.hold[i+len(r.begin):]
		r.started, r.skipEOL = true, true
	}
	if r.skipEOL && len(r.hold) > 0 {
		// The begin marker's line end is not output.
		if r.hold[0] == '\r' {
			r.hold = r.hold[1:]
		}
		if len(r.hold) > 0 {
			if r.hold[0] == '\n' {
				r.hold = r.hold[1:]
			}
			r.skipEOL = false
		}
	}
	if i := bytes.Index(r.hold, r.endPre); i >= 0 {
		rest := r.hold[i+len(r.endPre):]
		if j := bytes.Index(rest, r.endSuf); j >= 0 {
			r.out.Write(r.hold[:i])
			r.code, _ = strconv.Atoi(strings.TrimSpace(string(rest[:j])))
			r.done = true
			left := append([]byte(nil), rest[j+len(r.endSuf):]...)
			r.hold = nil
			return left
		}
		r.out.Write(r.hold[:i])
		r.hold = append([]byte(nil), r.hold[i:]...)
		return nil
	}
	// Only a tail that may be the start of the end marker waits for more.
	if n := len(r.hold) - partialSuffix(r.hold, r.endPre); n > 0 {
		r.out.Write(r.hold[:n])
		r.hold = append([]byte(nil), r.hold[n:]...)
	}
	return nil
}

// partialSuffix is the length of the longest end of b that is a proper
// start of marker.
func partialSuffix(b, marker []byte) int {
	for k := min(len(b), len(marker)-1); k > 0; k-- {
		if bytes.HasSuffix(b, marker[:k]) {
			return k
		}
	}
	return 0
}

// type sends input as typed at the keyboard.
func (sh *Shell) typeIn(s string) error {
	for b := []byte(s); len(b) > 0; {
		n := min(len(b), 32<<10)
		if err := sh.action(&pb.TerminalAction{Union: &pb.TerminalAction_Data{Data: &pb.TerminalData{
			TerminalId: sh.id, Data: append([]byte(nil), b[:n]...),
		}}}); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

var (
	posixReady = regexp.MustCompile("\x1eRDCLI:R([a-z]*):([^\x1e]*)\x1e")
	psReady    = regexp.MustCompile(`<<RDCLI:R:([^\r\n]*?)>>`)
)

// probe waits for the shell to read input, learns which shell it is and
// where it starts, and keeps rdcli's lines out of its history.
func (sh *Shell) probe(ctx context.Context) error {
	var line string
	var re *regexp.Regexp
	if sh.kind == ShellPowerShell {
		// One line, Enter is CR. The marker is built at run time so that the
		// echo of the line does not contain it.
		// Console programs write in the console's code page: UTF-8, not
		// the OEM one, which would arrive garbled.
		line = " if (Get-Module PSReadLine) { Set-PSReadLineOption -AddToHistoryHandler { param($l) -not $l.StartsWith(' ') } }; " +
			"try { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding } catch {}; " +
			"Write-Host ('<<RDCLI'+':R:'+(Get-Location).Path+'>>')\r"
		re = psReady
	} else {
		line = " setopt HIST_IGNORE_SPACE 2>/dev/null; HISTCONTROL=ignoreboth; " +
			`printf '\036RDCLI:R%s:%s\036\n' "${ZSH_VERSION:+zsh}" "$PWD"` + "\n"
		re = posixReady
	}
	if err := sh.typeIn(line); err != nil {
		return fmt.Errorf("%w: %v", ErrNotRun, err)
	}
	deadline := time.NewTimer(sh.o.ReadyTimeout)
	defer deadline.Stop()
	for {
		sh.mu.Lock()
		src := sh.idle.Bytes()
		if sh.kind == ShellPowerShell {
			src = []byte(CleanOutput(src))
		}
		m := re.FindSubmatch(src)
		ended, msg, ch := sh.ended, sh.endMsg, sh.changed
		if m != nil {
			if sh.kind != ShellPowerShell {
				sh.kind = ShellPOSIX
				if string(m[1]) == "zsh" {
					sh.kind = ShellZsh
				}
				sh.cwd = string(m[2])
			} else {
				sh.cwd = strings.TrimSpace(string(m[1]))
			}
			sh.idle = &capBuffer{max: 4 * sh.o.MaxOutput}
		}
		sh.mu.Unlock()
		switch {
		case m != nil:
			return nil
		case ended:
			return fmt.Errorf("%w: %s", ErrShellEnded, msg)
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			if sh.kind == ShellPowerShell {
				return errors.New("the shell on the device did not answer (rdcli needs PowerShell on Windows devices)")
			}
			return errors.New("the shell on the device did not answer (a POSIX shell is needed)")
		}
	}
}

// Kind is the shell found on the device.
func (sh *Shell) Kind() ShellKind { return sh.kind }

// Cwd is the working folder the shell started in.
func (sh *Shell) Cwd() string { return sh.cwd }

// Ended reports whether the shell is gone, and why.
func (sh *Shell) Ended() (bool, string) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sh.ended, sh.endMsg
}

// Running reports whether a command is still running.
func (sh *Shell) Running() bool {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sh.cur != nil && !sh.cur.done
}

func (sh *Shell) commandInput(n int, cmd string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(cmd))
	if sh.kind == ShellPowerShell {
		run := "Invoke-Expression $__rdcli_c | Out-Host"
		if psExit.MatchString(cmd) {
			// exit would end this shell; in a dot-sourced script file it
			// ends only the script and sets $LASTEXITCODE, and variables
			// stay. Where scripts may not run (execution policy), as before.
			run = "$__rdcli_f=Join-Path ([IO.Path]::GetTempPath()) ('rdcli-'+[guid]::NewGuid().ToString('N')+'.ps1'); " +
				"[IO.File]::WriteAllText($__rdcli_f, $__rdcli_c, (New-Object Text.UTF8Encoding $true)); " +
				"try { . $__rdcli_f | Out-Host } catch [System.Management.Automation.PSSecurityException] { $Error.RemoveAt(0); Invoke-Expression $__rdcli_c | Out-Host } " +
				"finally { Remove-Item -LiteralPath $__rdcli_f -Force -ErrorAction SilentlyContinue }"
		}
		return fmt.Sprintf(" $__rdcli_c=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s')); "+
			"$__rdcli_e=$Error[0]; $global:LASTEXITCODE=0; $__rdcli_rc=0; Write-Host ('<<RDCLI'+':B%d>>'); "+
			"try { "+run+"; "+
			"if ($Error.Count -and -not [object]::ReferenceEquals($Error[0], $__rdcli_e)) { $__rdcli_rc=1 }; "+
			"if ($LASTEXITCODE) { $__rdcli_rc=$LASTEXITCODE } } "+
			"catch { $_ | Out-Host; $__rdcli_rc=1 }; "+
			"Write-Host ('<<RDCLI'+\":E%d:$__rdcli_rc>>\")\r", b64, n, n)
	}
	// The base64 goes in short lines (see wrapChunk).
	var sb strings.Builder
	sb.WriteString(" __rdcli_c=\n")
	for len(b64) > 0 {
		k := min(len(b64), wrapChunk)
		sb.WriteString(" __rdcli_c=${__rdcli_c}" + b64[:k] + "\n")
		b64 = b64[k:]
	}
	dec := `"$(printf %s "$__rdcli_c" | base64 -d 2>/dev/null || printf %s "$__rdcli_c" | base64 -D)"`
	begin := fmt.Sprintf(`printf '\036RDCLI:B%d\036\n'`, n)
	end := fmt.Sprintf(`printf '\036RDCLI:E%d:%%d\036\n' "$?"`, n)
	if sh.kind == ShellZsh {
		// An error inside eval (no matches found, a parse error) abandons
		// the rest of the line; "always" still runs.
		sb.WriteString(" " + begin + "; { { eval " + dec + "; } </dev/null; } always { " + end + "; TRY_BLOCK_ERROR=0; }\n")
	} else {
		sb.WriteString(" " + begin + "; { eval " + dec + "; } </dev/null; " + end + "\n")
	}
	return sb.String()
}

func (sh *Shell) newRun(n int) *shellRun {
	r := &shellRun{out: &capBuffer{max: 4 * sh.o.MaxOutput}}
	if sh.kind == ShellPowerShell {
		r.begin = []byte(fmt.Sprintf("<<RDCLI:B%d>>", n))
		r.endPre, r.endSuf = []byte(fmt.Sprintf("<<RDCLI:E%d:", n)), []byte(">>")
	} else {
		r.begin = []byte(fmt.Sprintf("\x1eRDCLI:B%d\x1e", n))
		r.endPre, r.endSuf = []byte(fmt.Sprintf("\x1eRDCLI:E%d:", n)), []byte("\x1e")
	}
	return r
}

// clean turns collected output into text. A Windows console's output is
// a screen, and so is free output (prompts, an interactive program's
// answer) anywhere: blanks padding its lines go.
func (sh *Shell) clean(b []byte, dropped int64, screen bool) (string, bool) {
	var s string
	if screen || sh.kind == ShellPowerShell {
		s = CleanScreen(b)
	} else {
		s = CleanOutput(b)
	}
	s = stripMarkers(s)
	out, cut := capText(s, sh.o.MaxOutput)
	return out, cut || dropped > 0
}

var markerRe = regexp.MustCompile("\x1e?RDCLI:[BER][^\x1e\n>]*(\x1e|>>)?|<<RDCLI:[^\n]*?>>")

// stripMarkers removes markers of abandoned commands from free output.
func stripMarkers(s string) string {
	if !strings.Contains(s, "RDCLI:") {
		return s
	}
	return markerRe.ReplaceAllString(s, "")
}

// drain takes the output collected so far; sh.mu is held.
func drain(c **capBuffer, max int) *capBuffer {
	old := *c
	*c = &capBuffer{max: max}
	return old
}

// Run types a command and waits until it finishes or ctx ends. On ctx's
// end the command goes on running (Result.Running): Read collects the
// rest, Send can interrupt it.
func (sh *Shell) Run(ctx context.Context, cmd string) (ShellResult, error) {
	sh.mu.Lock()
	if sh.ended {
		msg := sh.endMsg
		sh.mu.Unlock()
		return ShellResult{Ended: true}, fmt.Errorf("%w: %s", ErrShellEnded, msg)
	}
	if sh.cur != nil && !sh.cur.done {
		sh.mu.Unlock()
		return ShellResult{Running: true}, ErrBusy
	}
	sh.n++
	n := sh.n
	sh.cur = sh.newRun(n)
	sh.idle = &capBuffer{max: 4 * sh.o.MaxOutput}
	sh.mu.Unlock()
	if err := sh.typeIn(sh.commandInput(n, cmd)); err != nil {
		sh.mu.Lock()
		sh.cur = nil
		sh.mu.Unlock()
		return ShellResult{}, fmt.Errorf("%w: %v", ErrNotRun, err)
	}
	return sh.wait(ctx, nil)
}

// Read waits up to d for the running command to finish and returns its
// new output, or, with no command running, returns what the shell printed
// (waiting up to d for something to arrive).
func (sh *Shell) Read(ctx context.Context, d time.Duration) (ShellResult, error) {
	tctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	sh.mu.Lock()
	running := sh.cur != nil && !sh.cur.done
	sh.mu.Unlock()
	if running {
		return sh.wait(tctx, nil)
	}
	return sh.waitIdle(tctx)
}

// Send types input as is (an interactive program's answer, or "\x03" for
// Ctrl+C) and returns what the shell printed within d. An interrupt also
// gives up on the running command: its end will not be reported.
func (sh *Shell) Send(ctx context.Context, input string, d time.Duration) (ShellResult, error) {
	sh.mu.Lock()
	if sh.ended {
		msg := sh.endMsg
		sh.mu.Unlock()
		return ShellResult{Ended: true}, fmt.Errorf("%w: %s", ErrShellEnded, msg)
	}
	if strings.ContainsRune(input, 3) && sh.cur != nil && !sh.cur.done {
		r := sh.cur
		r.out.Write(r.hold)
		sh.idle.Write(r.out.Bytes())
		sh.cur = nil
	}
	sh.mu.Unlock()
	if sh.kind == ShellPowerShell {
		var lf LineEnds
		input = string(lf.ToCR([]byte(input)))
	}
	if err := sh.typeIn(input); err != nil {
		return ShellResult{}, err
	}
	tctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	sh.mu.Lock()
	running := sh.cur != nil && !sh.cur.done
	sh.mu.Unlock()
	if running {
		return sh.wait(tctx, nil)
	}
	<-tctx.Done() // let the answer arrive
	return sh.takeIdle()
}

// wait blocks until the current command is done, the shell ends or ctx ends.
func (sh *Shell) wait(ctx context.Context, _ any) (ShellResult, error) {
	for {
		sh.mu.Lock()
		r := sh.cur
		if r == nil {
			sh.mu.Unlock()
			return sh.waitIdle(ctx)
		}
		if r.done || sh.ended || ctx.Err() != nil {
			out := drain(&r.out, 4*sh.o.MaxOutput)
			res := ShellResult{}
			res.Output, res.Truncated = sh.clean(out.Bytes(), out.dropped, false)
			var err error
			switch {
			case r.done:
				res.ExitCode = r.code
				sh.cur = nil
			case sh.ended:
				res.Ended = true
				sh.cur = nil
				err = fmt.Errorf("%w: %s", ErrShellEnded, sh.endMsg)
			default:
				res.Running = true
			}
			sh.mu.Unlock()
			return res, err
		}
		ch := sh.changed
		sh.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
		}
	}
}

// waitIdle returns the free output once some arrived and the shell has
// been quiet for a moment, or when ctx ends.
func (sh *Shell) waitIdle(ctx context.Context) (ShellResult, error) {
	const quiet = 300 * time.Millisecond
	for {
		sh.mu.Lock()
		has := sh.idle.total > 0
		ended, msg := sh.ended, sh.endMsg
		ch := sh.changed
		if ended || ctx.Err() != nil || has {
			if has && !ended && ctx.Err() == nil {
				// wait for a pause before taking it
				sh.mu.Unlock()
				select {
				case <-ch:
					continue
				case <-time.After(quiet):
				case <-ctx.Done():
				}
				sh.mu.Lock()
			}
			out := drain(&sh.idle, 4*sh.o.MaxOutput)
			res := ShellResult{Ended: sh.ended}
			res.Output, res.Truncated = sh.clean(out.Bytes(), out.dropped, true)
			sh.mu.Unlock()
			if ended {
				return res, fmt.Errorf("%w: %s", ErrShellEnded, msg)
			}
			return res, nil
		}
		sh.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
		}
	}
}

// Close ends the shell's terminal.
func (sh *Shell) Close() {
	sh.mu.Lock()
	if !sh.ended {
		sh.end("closed")
	}
	sh.mu.Unlock()
	select {
	case <-sh.stop:
	default:
		close(sh.stop)
	}
	sh.action(&pb.TerminalAction{Union: &pb.TerminalAction_Close{Close: &pb.CloseTerminal{TerminalId: sh.id}}})
	sh.release()
}

// CleanScreen is CleanOutput for a Windows console's screen: trailing
// blanks of each line go, runs of empty lines shrink to one, and empty
// lines at both ends go.
func CleanScreen(b []byte) string {
	lines := strings.Split(CleanOutput(b), "\n")
	out := make([]string, 0, len(lines))
	blank := 0
	for _, l := range lines {
		l = strings.TrimRight(l, " \t")
		if l == "" {
			blank++
			if blank > 1 || len(out) == 0 {
				continue
			}
		} else {
			blank = 0
		}
		out = append(out, l)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// takeIdle returns the free output collected so far, without waiting.
func (sh *Shell) takeIdle() (ShellResult, error) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	out := drain(&sh.idle, 4*sh.o.MaxOutput)
	res := ShellResult{Ended: sh.ended}
	res.Output, res.Truncated = sh.clean(out.Bytes(), out.dropped, true)
	res.Running = sh.cur != nil && !sh.cur.done
	if sh.ended {
		return res, fmt.Errorf("%w: %s", ErrShellEnded, sh.endMsg)
	}
	return res, nil
}

// Run runs one command and reports its exit code on every system: on
// Windows it runs in a PowerShell Shell opened for it (Exec there cannot
// tell the exit code), elsewhere through Exec. When ctx ends the command
// is stopped and the result says TimedOut.
func (t *Terminals) Run(ctx context.Context, o ExecOptions) (ExecResult, error) {
	if !t.windows || o.Raw {
		return t.Exec(ctx, o)
	}
	sh, err := t.OpenShell(ctx, PersistOptions{MaxOutput: o.MaxOutput})
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, ErrNotRun) {
			return ExecResult{}, err
		}
		// No PowerShell: type the command as is.
		o.Raw = true
		return t.Exec(ctx, o)
	}
	defer sh.Close()
	res, err := sh.Run(ctx, o.Command)
	return ExecResult{Output: res.Output, Truncated: res.Truncated, OutputBytes: int64(len(res.Output)),
		ExitCode: res.ExitCode, ExitKnown: !res.Running && err == nil, TimedOut: res.Running}, err
}

// psExit finds the exit keyword in a PowerShell command (a mention in a
// string matches too, which only costs a temporary file).
var psExit = regexp.MustCompile(`(?i)(^|[^\w$-])exit($|[^\w-])`)

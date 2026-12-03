package term

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"

	"github.com/bropines/rdcli/pkg/pb"
	"github.com/bropines/rdcli/pkg/peer"
)

// Terminals runs one-shot commands, each in a terminal of its own, over one
// logged-in TERMINAL session, which stays open between commands. It is
// what a program (rdcli mcp) uses instead of RunShell: no console, the
// output is collected.
type Terminals struct {
	s       *peer.Session
	windows bool

	mu   sync.Mutex
	subs map[int32]*termSub
	next int32
	err  error
	dead chan struct{}
	stop context.CancelFunc
}

// termSub is one terminal's subscriber. The read loop only queues events
// for it (push never blocks), and a pump goroutine hands them on in order:
// a slow reader holds up its own terminal only, not the others on the
// session.
type termSub struct {
	ch   chan event
	gone chan struct{}

	mu      sync.Mutex
	q       []event
	qBytes  int
	dropped bool
	wake    chan struct{}
}

// maxQueued bounds the output queued for one reader that fell behind.
const maxQueued = 64 << 20

func newTermSub(buf int) *termSub {
	s := &termSub{ch: make(chan event, buf), gone: make(chan struct{}), wake: make(chan struct{}, 1)}
	go s.pump()
	return s
}

// push queues an event; past maxQueued, output is dropped (once noted).
func (s *termSub) push(ev event) {
	s.mu.Lock()
	if ev.data != nil && s.qBytes+len(ev.data) > maxQueued {
		if !s.dropped {
			s.dropped = true
			s.q = append(s.q, event{err: errors.New("output dropped: the reader fell behind")})
		}
		s.mu.Unlock()
		return
	}
	s.q = append(s.q, ev)
	s.qBytes += len(ev.data)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *termSub) pump() {
	for {
		s.mu.Lock()
		if len(s.q) == 0 {
			s.mu.Unlock()
			select {
			case <-s.wake:
				continue
			case <-s.gone:
				return
			}
		}
		ev := s.q[0]
		s.q[0] = event{}
		s.q = s.q[1:]
		s.qBytes -= len(ev.data)
		if s.qBytes == 0 {
			s.dropped = false
		}
		s.mu.Unlock()
		select {
		case s.ch <- ev:
		case <-s.gone:
			return
		}
	}
}

// NewTerminals takes over s: it reads all its messages from now on.
func NewTerminals(s *peer.Session) *Terminals {
	ctx, cancel := context.WithCancel(context.Background())
	t := &Terminals{s: s, windows: IsWindowsPeer(s), subs: map[int32]*termSub{}, next: 1, dead: make(chan struct{}), stop: cancel}
	go s.KeepAlive(ctx, 20*time.Second)
	go t.readLoop()
	return t
}

// Windows reports whether the device runs Windows: commands are typed as
// is there and their exit status is unknown (see ExecResult).
func (t *Terminals) Windows() bool { return t.windows }

// PeerInfo is what the device announced at login.
func (t *Terminals) PeerInfo() *pb.PeerInfo { return t.s.PeerInfo }

// Done is closed when the session is gone.
func (t *Terminals) Done() <-chan struct{} { return t.dead }

// Err is why the session ended.
func (t *Terminals) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

// Close ends the session.
func (t *Terminals) Close() {
	t.stop()
	t.s.Close("")
	<-t.dead
}

func (t *Terminals) readLoop() {
	dec, _ := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(maxChunk), zstd.WithDecoderConcurrency(1))
	defer dec.Close()
	for {
		m, err := t.s.Recv()
		if err != nil {
			t.mu.Lock()
			t.err = err
			close(t.dead)
			t.mu.Unlock()
			return
		}
		tr, ok := m.Union.(*pb.Message_TerminalResponse)
		if !ok {
			continue
		}
		var id int32
		var ev event
		switch u := tr.TerminalResponse.Union.(type) {
		case *pb.TerminalResponse_Opened:
			id, ev = u.Opened.GetTerminalId(), event{opened: u.Opened}
		case *pb.TerminalResponse_Data:
			data := u.Data.GetData()
			if u.Data.GetCompressed() {
				out, err := dec.DecodeAll(data, nil)
				if err != nil || len(out) > maxChunk {
					continue
				}
				data = out
			}
			if len(data) == 0 {
				continue
			}
			id, ev = u.Data.GetTerminalId(), event{data: data}
		case *pb.TerminalResponse_Closed:
			code := int(u.Closed.GetExitCode())
			id, ev = u.Closed.GetTerminalId(), event{exit: &code}
		case *pb.TerminalResponse_Error:
			id, ev = u.Error.GetTerminalId(), event{err: errors.New(u.Error.GetMessage())}
		default:
			continue
		}
		t.mu.Lock()
		sub := t.subs[id]
		t.mu.Unlock()
		if sub == nil {
			continue
		}
		sub.push(ev)
	}
}

// ExecOptions configures Exec.
type ExecOptions struct {
	Command string
	// Raw types the command as is (always on Windows devices).
	Raw bool
	// MaxOutput bounds the output kept (default 256 KiB): its start and
	// end are kept, the middle is left out.
	MaxOutput int
	// Cols and Rows size the terminal (default 200x50).
	Cols, Rows int
}

// ExecResult is how a command ended.
type ExecResult struct {
	// Output is what the command printed (stdout and stderr together),
	// with terminal control sequences removed and \n line ends.
	Output string
	// ExitCode is the command's exit status when ExitKnown.
	ExitCode int
	// ExitKnown is false on Windows devices (RustDesk reports 0 whatever
	// the shell exited with) and when the command did not finish.
	ExitKnown bool
	// Raw: the output is the terminal's screen, prompts and echo included.
	Raw bool
	// Truncated: Output leaves out part of OutputBytes.
	Truncated   bool
	OutputBytes int64
	// TimedOut: ctx ended first; the terminal was closed.
	TimedOut bool
}

// ErrNotRun wraps the failures that happen before the command is typed: it
// did not run, and running it again (on a new session) is safe.
var ErrNotRun = errors.New("the command was not run")

// Exec runs one command in a new terminal and waits until it ends or ctx
// is done. On POSIX devices (not Raw) only the command's own output is
// kept and its exit status is reported (see WrapCommand).
func (t *Terminals) Exec(ctx context.Context, o ExecOptions) (ExecResult, error) {
	if o.MaxOutput <= 0 {
		o.MaxOutput = 256 << 10
	}
	if o.Cols <= 0 || o.Rows <= 0 {
		o.Cols, o.Rows = 200, 50
	}
	raw := o.Raw || t.windows
	res := ExecResult{Raw: raw}
	select {
	case <-t.dead:
		return res, fmt.Errorf("%w: the session is gone: %v", ErrNotRun, t.Err())
	default:
	}

	t.mu.Lock()
	id := t.next
	t.next++
	sub := newTermSub(64)
	t.subs[id] = sub
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.subs, id)
		t.mu.Unlock()
		close(sub.gone)
	}()

	send := func(a *pb.TerminalAction) error {
		return t.s.Send(&pb.Message{Union: &pb.Message_TerminalAction{TerminalAction: a}})
	}
	closeTerm := func() {
		send(&pb.TerminalAction{Union: &pb.TerminalAction_Close{Close: &pb.CloseTerminal{TerminalId: id}}})
	}
	if err := send(&pb.TerminalAction{Union: &pb.TerminalAction_Open{Open: &pb.OpenTerminal{
		TerminalId: id, Rows: uint32(o.Rows), Cols: uint32(o.Cols),
	}}}); err != nil {
		return res, fmt.Errorf("%w: %v", ErrNotRun, err)
	}

	out := &capBuffer{max: 4 * o.MaxOutput}
	var filter *CommandFilter
	if !raw {
		filter = &CommandFilter{crlf: true}
	}
	// show collects output; done: the wrapped command finished.
	show := func(d []byte) (done bool, code int) {
		if filter == nil {
			out.Write(d)
			return false, 0
		}
		b, done, code := filter.Feed(d)
		out.Write(b)
		return done, code
	}
	finish := func() ExecResult {
		res.Output, res.Truncated = capText(CleanOutput(out.Bytes()), o.MaxOutput)
		res.Truncated = res.Truncated || out.dropped > 0
		res.OutputBytes = out.total
		return res
	}

	// Wait for the terminal to open; output may come in the same burst.
	timer := time.NewTimer(openTimeout)
	defer timer.Stop()
	var early [][]byte
wait:
	for {
		select {
		case <-ctx.Done():
			closeTerm()
			return res, fmt.Errorf("%w: %v", ErrNotRun, ctx.Err())
		case <-t.dead:
			return res, fmt.Errorf("%w: the session is gone: %v", ErrNotRun, t.Err())
		case <-timer.C:
			closeTerm()
			return res, fmt.Errorf("%w: the device did not open a terminal", ErrNotRun)
		case ev := <-sub.ch:
			switch {
			case ev.err != nil:
				return res, fmt.Errorf("%w: %v", ErrNotRun, ev.err)
			case ev.opened != nil:
				if !ev.opened.GetSuccess() {
					msg := ev.opened.GetMessage()
					if msg == "" {
						msg = "the device could not open a terminal"
					}
					return res, fmt.Errorf("%w: %s", ErrNotRun, msg)
				}
				break wait
			case ev.data != nil:
				early = append(early, ev.data)
			case ev.exit != nil:
				return res, fmt.Errorf("%w: the terminal closed at once", ErrNotRun)
			}
		}
	}
	timer.Stop()

	for _, d := range early {
		if done, code := show(d); done {
			closeTerm()
			res.ExitCode, res.ExitKnown = code, true
			return finish(), nil
		}
	}
	var input string
	switch {
	case filter != nil:
		input = WrapCommand(o.Command)
	case t.windows:
		// Enter is CR (see RunShell).
		input = o.Command + "\r" + "exit\r"
	default:
		input = o.Command + "\nexit\n"
	}
	for b := []byte(input); len(b) > 0; {
		n := min(len(b), 32<<10)
		if err := send(&pb.TerminalAction{Union: &pb.TerminalAction_Data{Data: &pb.TerminalData{
			TerminalId: id, Data: append([]byte(nil), b[:n]...),
		}}}); err != nil {
			return res, fmt.Errorf("sending the command: %w", err)
		}
		b = b[n:]
	}

	// Windows devices report the end of a shell only after more input
	// (see RunShell): a resize to the same size every 2 seconds.
	var nudge <-chan time.Time
	if t.windows {
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		nudge = tk.C
	}
	for {
		select {
		case <-ctx.Done():
			closeTerm()
			res.TimedOut = true
			return finish(), nil
		case <-t.dead:
			res.Output, _ = capText(CleanOutput(out.Bytes()), o.MaxOutput)
			return res, fmt.Errorf("the connection to the device ended while the command ran: %v", t.Err())
		case <-nudge:
			send(&pb.TerminalAction{Union: &pb.TerminalAction_Resize{Resize: &pb.ResizeTerminal{
				TerminalId: id, Rows: uint32(o.Rows), Cols: uint32(o.Cols),
			}}})
		case ev := <-sub.ch:
			switch {
			case ev.err != nil:
				// RustDesk reports a failing terminal here; it may go on.
				out.Write([]byte("\n[" + ev.err.Error() + "]\n"))
			case ev.data != nil:
				if done, code := show(ev.data); done {
					closeTerm()
					res.ExitCode, res.ExitKnown = code, true
					return finish(), nil
				}
			case ev.exit != nil:
				if filter != nil && !filter.started {
					return finish(), errors.New("the shell on the device ended without running the command (not a POSIX shell? try raw)")
				}
				res.ExitCode, res.ExitKnown = *ev.exit, !t.windows
				return finish(), nil
			}
		}
	}
}

// capBuffer keeps the first and the last max/2 bytes written.
type capBuffer struct {
	max     int
	head    []byte
	tail    []byte
	total   int64
	dropped int64
}

func (c *capBuffer) Write(p []byte) (int, error) {
	c.total += int64(len(p))
	half := c.max / 2
	if room := half - len(c.head); room > 0 {
		n := min(room, len(p))
		c.head = append(c.head, p[:n]...)
		p = p[n:]
	}
	if len(p) == 0 {
		return len(p), nil
	}
	c.tail = append(c.tail, p...)
	if over := len(c.tail) - half; over > 0 {
		c.dropped += int64(over)
		c.tail = append(c.tail[:0], c.tail[over:]...)
	}
	return len(p), nil
}

// Bytes returns what was kept.
func (c *capBuffer) Bytes() []byte {
	if c.dropped == 0 {
		return append(append([]byte(nil), c.head...), c.tail...)
	}
	var b bytes.Buffer
	b.Write(c.head)
	fmt.Fprintf(&b, "\n[... %d bytes left out ...]\n", c.dropped)
	b.Write(c.tail)
	return b.Bytes()
}

// capText keeps the start (3/4) and the end (1/4) of s within max bytes.
func capText(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	headN, tailN := max*3/4, max/4
	head, tail := s[:headN], s[len(s)-tailN:]
	for len(head) > 0 {
		if r, size := utf8.DecodeLastRuneInString(head); r != utf8.RuneError || size > 1 {
			break
		}
		head = head[:len(head)-1] // a rune cut in two
	}
	for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	return fmt.Sprintf("%s\n[... %d bytes left out ...]\n%s", head, len(s)-len(head)-len(tail), tail), true
}

// CleanOutput turns terminal output into plain text for a program: escape
// sequences (colors, cursor movement, window titles) and other control
// characters go, line ends become \n, invalid UTF-8 becomes U+FFFD.
// A cursor move to another line (Windows consoles redraw that way) ends
// the line.
func CleanOutput(b []byte) string {
	s := strings.ToValidUTF8(string(b), "�")
	out := make([]byte, 0, len(s))
	newline := func() {
		if len(out) > 0 && out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
	}
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == 0x1b || r == 0x9b:
			n, final := skipEscape(s[i:])
			switch final {
			case 'H', 'f', 'E', 'F':
				newline()
			case 'C':
				// Cursor forward: Windows consoles print runs of blanks so.
				if strings.HasPrefix(s[i:], "\x1b[") {
					k, err := strconv.Atoi(s[i+2 : i+n-1])
					if err != nil || k < 1 {
						k = 1
					}
					out = append(out, strings.Repeat(" ", min(k, 1000))...)
				}
			}
			i += n
			continue
		case r == '\r':
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
				continue
			}
			// a lone CR: a redraw of the line, or an old Mac line end
			newline()
		case r == '\n' || r == '\t':
			out = append(out, byte(r))
		case r == '\b':
			if len(out) > 0 && out[len(out)-1] != '\n' {
				_, n := utf8.DecodeLastRune(out)
				out = out[:len(out)-n]
			}
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
		default:
			out = append(out, s[i:i+size]...)
		}
		i += size
	}
	return string(out)
}

// skipEscape returns the length of the escape sequence at the start of s
// and, for a CSI sequence, its final byte.
func skipEscape(s string) (n int, final byte) {
	i := 1
	if s[0] == 0xc2 { // U+009B CSI in UTF-8
		i = 2
	} else if len(s) > 1 {
		switch s[1] {
		case '[':
			i = 2
		case ']', 'P', '_', '^', 'X':
			// string: up to BEL or ST (ESC \)
			for j := 2; j < len(s); j++ {
				if s[j] == 0x07 {
					return j + 1, 0
				}
				if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
					return j + 2, 0
				}
			}
			return len(s), 0
		case '(', ')', '*', '+', '#', '%':
			return min(3, len(s)), 0
		default:
			return 2, s[1]
		}
	} else {
		return 1, 0
	}
	// CSI: parameters and intermediates, then a final byte 0x40..0x7e.
	for j := i; j < len(s); j++ {
		if c := s[j]; c >= 0x40 && c <= 0x7e {
			return j + 1, c
		}
	}
	return len(s), 0
}

// Package term runs commands on RustDesk's remote terminal from a program:
// one-shot commands (Terminals.Exec) and long-lived shells (Shell) over one
// logged-in TERMINAL session, with the output collected and cleaned.
package term

import (
	"strings"
	"time"

	"github.com/bropines/rdcli/pkg/pb"
	"github.com/bropines/rdcli/pkg/peer"
)

const (
	maxChunk    = 4 << 20
	openTimeout = 20 * time.Second
)

// ShellOptions configures a terminal login and an interactive shell.
type ShellOptions struct {
	// Persistent asks the device to keep the shell running when the link
	// drops, for a later reattach with the printed service id.
	Persistent bool
	// ServiceID reattaches to an earlier persistent shell.
	ServiceID string
	// Escape is the escape character at the start of a line (default '~';
	// -1 disables): "~." disconnects, "~~" sends one "~", "~?" lists them.
	Escape int
	// Command is run in the shell, which then exits. On POSIX peers only its
	// output is printed and its exit status returned (see WrapCommand).
	Command string
	// RawCommand types Command as is, followed by exit: the output then
	// includes the prompts and the shell's echo (Windows peers always).
	RawCommand bool
}

// LoginFields returns the LoginRequest fields of a terminal session.
func LoginFields(o ShellOptions, osUser, osPassword string) func(*pb.LoginRequest) {
	return func(lr *pb.LoginRequest) {
		if o.Persistent {
			lr.Option = &pb.OptionMessage{TerminalPersistent: pb.OptionMessage_Yes}
		}
		if osUser != "" {
			lr.OsLogin = &pb.OSLogin{Username: osUser, Password: osPassword}
		}
		lr.Union = &pb.LoginRequest_Terminal{Terminal: &pb.Terminal{ServiceId: o.ServiceID}}
	}
}

// LoginErrorCode classifies a terminal login refusal.
func LoginErrorCode(e string) peer.Code {
	l := strings.ToLower(e)
	switch {
	case strings.Contains(l, "no permission") || strings.Contains(l, "not allowed") || strings.Contains(l, "disabled"):
		return peer.CodePermissionDenied
	default:
		return peer.CodeLogin
	}
}

type event struct {
	data   []byte
	exit   *int
	err    error
	opened *pb.TerminalOpened
}

// LineEnds turns piped line ends into the Enter (CR) a Windows console
// expects: LF and CRLF become CR, also across reads.
type LineEnds struct{ lastCR bool }

// ToCR converts one read.
func (l *LineEnds) ToCR(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for _, c := range in {
		switch {
		case c == '\n' && l.lastCR:
		case c == '\n':
			out = append(out, '\r')
		default:
			out = append(out, c)
		}
		l.lastCR = c == '\r'
	}
	return out
}

// IsWindowsPeer reports whether the logged-in device runs Windows.
func IsWindowsPeer(s *peer.Session) bool {
	return s.PeerInfo != nil && strings.Contains(strings.ToLower(s.PeerInfo.GetPlatform()), "windows")
}

// Sanitize drops control characters (escape sequences included) from text a
// server or peer sent, before it reaches a terminal or a program.
func Sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

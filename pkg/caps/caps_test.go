package caps

import (
	"errors"
	"testing"

	"github.com/bropines/rdcli/pkg/pb"
)

func TestGuess(t *testing.T) {
	a := Guess("Android", "1.4.2")
	if a.Of(Terminal) != Unsupported || a.Reasons[Terminal] != ReasonAndroid || a.Of(Files) != Supported ||
		a.Of(Forward) != Unknown || a.Of(Screen) != Unknown || a.Reasons[Screen] != ReasonNeedsUser || a.Unattended != Unknown {
		t.Fatalf("android %+v", a)
	}
	err := a.Require(Terminal)
	var ue *UnsupportedError
	if !errors.Is(err, ErrUnsupported) || !errors.As(err, &ue) || ue.Reason != ReasonAndroid || a.Require(Files) != nil {
		t.Fatalf("android require: %v", err)
	}
	for _, cp := range All {
		if i := Guess("iOS", ""); i.Of(cp) != Unsupported || i.Reasons[cp] != ReasonIOS {
			t.Fatalf("ios %s: %+v", cp, i)
		}
	}
	w := Guess("Windows", "1.3.9")
	if w.Of(Terminal) != Unsupported || w.Reasons[Terminal] != ReasonOldVersion || w.Of(ForwardMux) != Unsupported {
		t.Fatalf("old windows %+v", w)
	}
	if s := Guess("Windows", "1.5.3"); s.Of(Screenshot) != Supported || Guess("Windows", "1.4.2").Of(Screenshot) != Unknown || a.Of(Screenshot) != Unknown {
		t.Fatalf("screenshot %+v", s)
	}
	m := Guess("Mac OS", "")
	if m.OS != OSMacOS || m.Of(Terminal) != Unknown || m.Require(Terminal) != nil {
		t.Fatalf("mac %+v", m)
	}
	if CompareVersions("1.10.0", "1.9") != 1 || CompareVersions("1.4.1-beta", "1.4.1") != 0 {
		t.Fatal("versions")
	}
}

func TestFromPeerInfo(t *testing.T) {
	pi := func(platform, version, user, add string, term, mux bool) *pb.PeerInfo {
		return &pb.PeerInfo{Platform: platform, Version: version, Username: user, PlatformAdditions: add,
			Features: &pb.Features{Terminal: term, PortForwardMux: mux}}
	}
	// A Windows without ConPTY.
	c := FromPeerInfo(pi("Windows", "1.5.1", "bob", `{"is_installed":true}`, false, true), pb.ConnType_FILE_TRANSFER)
	if c.Of(Terminal) != Unsupported || c.Reasons[Terminal] != ReasonConPTY || c.Of(ForwardMux) != Supported ||
		c.Installed == nil || !*c.Installed || c.Of(Screen) != Supported {
		t.Fatalf("windows %+v", c)
	}
	// Portable RustDesk at the Windows login screen.
	c = FromPeerInfo(pi("Windows", "1.5.1", "", `{"is_installed":false}`, true, false), pb.ConnType_TERMINAL)
	if c.Of(Screen) != Unsupported || c.Reasons[Screen] != ReasonPortable || c.Of(Terminal) != Supported || c.Of(ForwardMux) != Unsupported {
		t.Fatalf("portable %+v", c)
	}
	// Wayland: the login screen cannot be captured, a session asks the user.
	c = FromPeerInfo(pi("Linux", "1.5.1", "", `{"is_wayland":true}`, true, true), pb.ConnType_TERMINAL)
	if !c.Wayland || c.Of(Screen) != Unsupported || c.Reasons[Screen] != ReasonWaylandLogin {
		t.Fatalf("wayland login %+v", c)
	}
	c = FromPeerInfo(pi("Linux", "1.5.1", "alice", `{"is_wayland":true}`, true, true), pb.ConnType_TERMINAL)
	if c.Of(Screen) != Unknown || c.Reasons[Screen] != ReasonNeedsUser {
		t.Fatalf("wayland %+v", c)
	}
	// A port-forward login says nothing about the terminal.
	c = FromPeerInfo(pi("Linux", "1.5.1", "", "", false, true), pb.ConnType_PORT_FORWARD)
	if c.Of(Terminal) != Unknown {
		t.Fatalf("port forward %+v", c)
	}
	// Android announces no terminal for its own reason.
	c = FromPeerInfo(pi("Android", "1.4.2", "", "", false, false), pb.ConnType_FILE_TRANSFER)
	if c.Reasons[Terminal] != ReasonAndroid {
		t.Fatalf("android %+v", c)
	}
}

func TestRefused(t *testing.T) {
	c := Guess("Linux", "1.5.1")
	if !c.Refused("No permission of terminal") || c.Of(Terminal) != Unsupported || c.Reasons[ExitCode] != ReasonPermissionOff {
		t.Fatalf("terminal off %+v", c)
	}
	if !c.Refused("No permission of IP tunneling") || c.Of(ForwardMux) != Unsupported {
		t.Fatalf("tunnel off %+v", c)
	}
	if !c.Refused(`Unsupported display server type "tty", x11 or wayland expected`) || c.Reasons[Screen] != ReasonHeadlessLinux {
		t.Fatalf("headless %+v", c)
	}
	if c.Of(Screenshot) != Unsupported {
		t.Fatalf("headless screenshot %+v", c)
	}
	if c.Refused("Wrong Password") {
		t.Fatal("a wrong password is not a refusal")
	}
}

// Package caps says what a RustDesk device can do: from what it announced
// at login (FromPeerInfo), from its login errors (Capabilities.Refused),
// or guessed from inventory data before connecting (Guess). It decides by
// facts (features.terminal, features.port_forward_mux, platform,
// platform_additions, "No permission of ..." errors); the version only
// fills in for facts a device does not announce.
//
// Unsupported is a status with a reason, not a failure: a fleet of
// Windows PCs and Android phones gets a report, not a crash.
package caps

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/bropines/rdcli/pkg/pb"
)

// OS is a device's operating system family.
type OS string

const (
	OSWindows OS = "windows"
	OSLinux   OS = "linux"
	OSMacOS   OS = "macos"
	OSAndroid OS = "android"
	OSIOS     OS = "ios"
	OSUnknown OS = "unknown"
)

// ParseOS maps RustDesk's platform names ("Windows", "Mac OS", "Linux",
// "Android") to an OS.
func ParseOS(platform string) OS {
	p := strings.ToLower(platform)
	switch {
	case strings.Contains(p, "windows"):
		return OSWindows
	case strings.Contains(p, "mac"), strings.Contains(p, "darwin"):
		return OSMacOS
	case strings.Contains(p, "android"):
		return OSAndroid
	case strings.Contains(p, "ios"), strings.Contains(p, "iphone"), strings.Contains(p, "ipad"):
		return OSIOS
	case strings.Contains(p, "linux"):
		return OSLinux
	}
	return OSUnknown
}

// Support says whether a device can do something.
type Support string

const (
	Supported   Support = "supported"
	Unsupported Support = "unsupported"
	Unknown     Support = "unknown" // not known (yet): try it
)

// Capability is something a client can do on a device.
type Capability string

const (
	Terminal   Capability = "terminal"    // shells and commands
	ExitCode   Capability = "exit_code"   // commands report their exit code
	Files      Capability = "files"       // list, read, write, copy
	Forward    Capability = "forward"     // port forwarding
	ForwardMux Capability = "forward_mux" // multiplexed (encrypted) forwarding
	Screen     Capability = "screen"      // the screen (remote view, screenshots)
	Screenshot Capability = "screenshot"  // the device takes a PNG itself (ScreenshotRequest)
)

// All lists the capabilities in a stable order.
var All = []Capability{Terminal, ExitCode, Files, Forward, ForwardMux, Screen, Screenshot}

// Reason is why a capability is Unsupported or Unknown, as a stable code.
type Reason string

const (
	ReasonIOS           Reason = "ios"                // RustDesk on iOS has no server side
	ReasonAndroid       Reason = "android"            // RustDesk on Android has no terminal
	ReasonConPTY        Reason = "conpty-unsupported" // Windows older than 10 1809: no ConPTY
	ReasonPermissionOff Reason = "permission-off"     // turned off in the device's settings
	ReasonHeadlessLinux Reason = "headless-linux"     // no X11 or Wayland session
	ReasonWaylandLogin  Reason = "wayland-login"      // Wayland at the login screen
	ReasonOldVersion    Reason = "old-version"        // the device's RustDesk is too old
	ReasonNeedsUser     Reason = "needs-user"         // a person confirms on the device
	ReasonPortable      Reason = "portable"           // the portable (not installed) RustDesk cannot
	ReasonNotAnnounced  Reason = "not-announced"      // the device does not offer it, for no known reason
	ReasonNotVerified   Reason = "not-verified"       // nobody has tried it yet
	ReasonAfterLogin    Reason = "after-login"        // known after connecting
	ReasonNoUser        Reason = "no-user"            // nobody is logged on at the device
)

// ErrUnsupported: the device cannot do what was asked. Errors from
// Capabilities.Require are *UnsupportedError and match it with errors.Is.
var ErrUnsupported = errors.New("unsupported")

// UnsupportedError says what a device cannot do and why.
type UnsupportedError struct {
	Capability Capability
	Reason     Reason
	Why        string
	// Err is the error the device answered with, if any.
	Err error
}

func (e *UnsupportedError) Error() string { return "unsupported: " + e.Why }

// Is makes errors.Is(err, ErrUnsupported) true.
func (e *UnsupportedError) Is(target error) bool { return target == ErrUnsupported }

// Unwrap returns Err.
func (e *UnsupportedError) Unwrap() error { return e.Err }

// Capabilities is what a device can do.
type Capabilities struct {
	OS       OS
	Platform string // as RustDesk names it
	Version  string // RustDesk version, if known
	// Username is the user logged in at the device ("" on Windows: the
	// login screen or no session).
	Username string
	// Installed: Windows only, RustDesk is installed (not portable); nil
	// when not announced.
	Installed *bool
	// Wayland: a Linux device runs Wayland.
	Wayland bool
	// Unattended: a login works without a person at the device (a password
	// or a hash). Supported after such a login, Unsupported when the
	// device has no permanent password (only a person can accept), else
	// Unknown.
	Unattended Support
	// Support, Reasons and Why: per capability. Reasons and Why are set
	// for Unsupported and Unknown entries.
	Support map[Capability]Support
	Reasons map[Capability]Reason
	Why     map[Capability]string
}

// Of returns the support for cp (Unknown if not set).
func (c Capabilities) Of(cp Capability) Support {
	if s, ok := c.Support[cp]; ok {
		return s
	}
	return Unknown
}

// Require returns nil when cp is supported or unknown (try it), and an
// *UnsupportedError when the device cannot do it.
func (c Capabilities) Require(cp Capability) error {
	if c.Of(cp) != Unsupported {
		return nil
	}
	why := c.Why[cp]
	if why == "" {
		why = fmt.Sprintf("the device does not support %s", cp)
	}
	return &UnsupportedError{Capability: cp, Reason: c.Reasons[cp], Why: why}
}

// Set records one entry.
func (c *Capabilities) Set(cp Capability, s Support, r Reason, why string) {
	if c.Support == nil {
		c.Support, c.Reasons, c.Why = map[Capability]Support{}, map[Capability]Reason{}, map[Capability]string{}
	}
	c.Support[cp] = s
	delete(c.Reasons, cp)
	delete(c.Why, cp)
	if r != "" {
		c.Reasons[cp] = r
	}
	if why != "" {
		c.Why[cp] = why
	}
}

// TerminalSince and MuxSince are the first RustDesk versions with the
// terminal and with multiplexed forwarding, for devices that do not say.
const (
	TerminalSince = "1.4.1"
	MuxSince      = "1.5.0"
	// ScreenshotVerified is the oldest version screenshots were tried on.
	ScreenshotVerified = "1.5.3"
)

// FromPeerInfo is what a device announced when a connection of type ct
// logged in. A port-forward login announces only port_forward_mux, so it
// says nothing about the terminal.
func FromPeerInfo(pi *pb.PeerInfo, ct pb.ConnType) Capabilities {
	c := Guess(pi.GetPlatform(), pi.GetVersion())
	c.Username = pi.GetUsername()
	var add struct {
		Installed *bool `json:"is_installed"`
		Wayland   bool  `json:"is_wayland"`
	}
	if s := pi.GetPlatformAdditions(); s != "" {
		json.Unmarshal([]byte(s), &add)
	}
	c.Installed, c.Wayland = add.Installed, add.Wayland
	f := pi.GetFeatures()
	if ct != pb.ConnType_PORT_FORWARD && c.OS != OSAndroid && c.OS != OSIOS {
		if f.GetTerminal() {
			c.Set(Terminal, Supported, "", "")
			c.Set(ExitCode, Supported, "", "")
		} else {
			r, why := ReasonOldVersion, "RustDesk "+c.Version+" has no remote terminal ("+TerminalSince+"+ has)"
			switch {
			case c.Version == "":
				why = "the device announces no remote terminal (RustDesk older than " + TerminalSince + "?)"
			case !versionLess(c.Version, TerminalSince) && c.OS == OSWindows:
				r, why = ReasonConPTY, "this Windows has no ConPTY (Windows 10 1809 or later has)"
			case !versionLess(c.Version, TerminalSince):
				r, why = ReasonNotAnnounced, "the device announces no remote terminal"
			}
			c.Set(Terminal, Unsupported, r, why)
			c.Set(ExitCode, Unsupported, r, why)
		}
	}
	if f.GetPortForwardMux() {
		c.Set(ForwardMux, Supported, "", "")
	} else if c.Of(Forward) != Unsupported {
		c.Set(ForwardMux, Unsupported, ReasonOldVersion, "the device takes only the unencrypted legacy forwarding (RustDesk "+MuxSince+"+ multiplexes)")
	}
	c.screen()
	return c
}

// Guess is what a device can probably do, from its platform and version
// as an inventory (address book, panel) reports them; what only the
// device can tell is Unknown.
func Guess(platform, version string) Capabilities {
	c := Capabilities{OS: ParseOS(platform), Platform: platform, Version: version, Unattended: Unknown}
	if c.OS == OSIOS {
		why := "RustDesk on iOS cannot be controlled (it has no server side)"
		for _, cp := range All {
			c.Set(cp, Unsupported, ReasonIOS, why)
		}
		return c
	}
	switch {
	case c.OS == OSAndroid:
		why := "RustDesk on Android has no remote terminal"
		c.Set(Terminal, Unsupported, ReasonAndroid, why)
		c.Set(ExitCode, Unsupported, ReasonAndroid, why)
	case version != "" && versionLess(version, TerminalSince):
		why := "RustDesk " + version + " has no remote terminal (" + TerminalSince + "+ has)"
		c.Set(Terminal, Unsupported, ReasonOldVersion, why)
		c.Set(ExitCode, Unsupported, ReasonOldVersion, why)
	default:
		why := "known after connecting (the terminal can be turned off on the device)"
		c.Set(Terminal, Unknown, ReasonAfterLogin, why)
		c.Set(ExitCode, Unknown, ReasonAfterLogin, why)
	}
	c.Set(Files, Supported, "", "")
	if c.OS == OSAndroid {
		c.Set(Forward, Unknown, ReasonNotVerified, "not verified on Android yet")
	} else {
		c.Set(Forward, Supported, "", "")
	}
	if version != "" && versionLess(version, MuxSince) {
		c.Set(ForwardMux, Unsupported, ReasonOldVersion, "RustDesk "+version+" takes only the unencrypted legacy forwarding")
	} else {
		c.Set(ForwardMux, Unknown, ReasonAfterLogin, "known after connecting")
	}
	c.screen()
	return c
}

func (c *Capabilities) screen() {
	defer c.screenshot()
	switch {
	case c.OS == OSIOS:
	case c.OS == OSAndroid:
		c.Set(Screen, Unknown, ReasonNeedsUser, "Android asks the person at the phone to allow screen capture")
	case c.OS == OSLinux && c.Wayland && c.Username == "":
		c.Set(Screen, Unsupported, ReasonWaylandLogin, "the device shows a Wayland login screen, which RustDesk cannot capture")
	case c.OS == OSLinux && c.Wayland:
		c.Set(Screen, Unknown, ReasonNeedsUser, "Wayland asks the person at the device to allow screen sharing")
	case c.OS == OSWindows && c.Installed != nil && !*c.Installed && c.Username == "":
		c.Set(Screen, Unsupported, ReasonPortable, "the portable RustDesk cannot show the Windows login screen")
	default:
		c.Set(Screen, Supported, "", "")
	}
}

func (c *Capabilities) screenshot() {
	switch s := c.Of(Screen); {
	case c.OS == OSIOS:
	case s != Supported:
		c.Set(Screenshot, s, c.Reasons[Screen], c.Why[Screen])
	case c.Version != "" && !versionLess(c.Version, ScreenshotVerified):
		c.Set(Screenshot, Supported, "", "")
	default:
		c.Set(Screenshot, Unknown, ReasonNotVerified, "RustDesk older than "+ScreenshotVerified+" may ignore screenshot requests")
	}
}

// Refused updates c from a login error or close reason: "No permission
// of terminal" (the permission is off on the device), "Unsupported display
// server" (a Linux device with no graphical session). It reports whether
// msg was one of these.
func (c *Capabilities) Refused(msg string) bool {
	cp, r, ok := Refusal(msg)
	if !ok {
		return false
	}
	why := "turned off in the device's RustDesk settings (" + msg + ")"
	if r == ReasonHeadlessLinux {
		why = "the device has no graphical session (" + msg + ")"
	}
	c.Set(cp, Unsupported, r, why)
	switch cp {
	case Terminal:
		c.Set(ExitCode, Unsupported, r, why)
	case Forward:
		c.Set(ForwardMux, Unsupported, r, why)
	case Screen:
		c.Set(Screenshot, Unsupported, r, why)
	}
	return true
}

// Refusal maps a login error or close reason to the capability it denies.
func Refusal(msg string) (Capability, Reason, bool) {
	l := strings.ToLower(msg)
	switch {
	case strings.Contains(l, "no permission of terminal"):
		return Terminal, ReasonPermissionOff, true
	case strings.Contains(l, "no permission of file transfer"):
		return Files, ReasonPermissionOff, true
	case strings.Contains(l, "no permission of ip tunneling"):
		return Forward, ReasonPermissionOff, true
	case strings.Contains(l, "unsupported display server"):
		return Screen, ReasonHeadlessLinux, true
	}
	return "", "", false
}

func versionLess(a, b string) bool { return CompareVersions(a, b) < 0 }

// CompareVersions compares dotted versions numerically ("1.4.0" <
// "1.4.1"; "1.10" > "1.9"; a suffix after a number, "1.4.1-beta", is
// ignored) and returns -1, 0 or 1.
func CompareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(pa), len(pb)) {
		var x, y int
		if i < len(pa) {
			x = leadingInt(pa[i])
		}
		if i < len(pb) {
			y = leadingInt(pb[i])
		}
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
	}
	return 0
}

func leadingInt(s string) int {
	s = strings.TrimSpace(s)
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	v, _ := strconv.Atoi(s[:n])
	return v
}

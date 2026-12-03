package rdclient

import (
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
	Unknown     Support = "unknown" // not known before connecting
)

// Capability is something rdcli can do on a device.
type Capability string

const (
	CapTerminal   Capability = "terminal"    // shells and commands
	CapExitCode   Capability = "exit_code"   // commands report their exit code
	CapFiles      Capability = "files"       // list, read, write, copy
	CapForward    Capability = "forward"     // port forwarding
	CapForwardMux Capability = "forward_mux" // multiplexed (encrypted) forwarding
)

// AllCapabilities lists them in a stable order.
var AllCapabilities = []Capability{CapTerminal, CapExitCode, CapFiles, CapForward, CapForwardMux}

// ErrUnsupported: the device cannot do what was asked (Classify:
// StatusUnsupported). Errors from Capabilities.Require wrap it.
var ErrUnsupported = errors.New("unsupported")

// Capabilities is what a device can do, from what it announced at login
// (CapabilitiesOf) or guessed from inventory data (GuessCapabilities).
type Capabilities struct {
	OS       OS
	Platform string // as RustDesk names it
	Version  string // RustDesk version, if known
	Support  map[Capability]Support
	// Why explains each Unsupported or Unknown entry.
	Why map[Capability]string
}

// Of returns the support for c (Unknown if not set).
func (c Capabilities) Of(cp Capability) Support {
	if s, ok := c.Support[cp]; ok {
		return s
	}
	return Unknown
}

// Require returns nil when cp is supported or unknown (try it), and an
// error wrapping ErrUnsupported when the device cannot do it.
func (c Capabilities) Require(cp Capability) error {
	if c.Of(cp) != Unsupported {
		return nil
	}
	why := c.Why[cp]
	if why == "" {
		why = fmt.Sprintf("the device does not support %s", cp)
	}
	return fmt.Errorf("%w: %s", ErrUnsupported, why)
}

func (c *Capabilities) set(cp Capability, s Support, why string) {
	if c.Support == nil {
		c.Support, c.Why = map[Capability]Support{}, map[Capability]string{}
	}
	c.Support[cp] = s
	if why != "" {
		c.Why[cp] = why
	}
}

// terminalSince and muxSince are the first RustDesk versions with the
// terminal and with multiplexed forwarding.
const (
	terminalSince = "1.4.1"
	muxSince      = "1.5.0"
)

// CapabilitiesOf is what a logged-in device announced.
func CapabilitiesOf(pi *pb.PeerInfo) Capabilities {
	c := Capabilities{OS: ParseOS(pi.GetPlatform()), Platform: pi.GetPlatform(), Version: pi.GetVersion()}
	f := pi.GetFeatures()
	if f.GetTerminal() {
		c.set(CapTerminal, Supported, "")
		c.set(CapExitCode, Supported, "")
	} else {
		why := "the device has no remote terminal"
		switch {
		case c.OS == OSAndroid || c.OS == OSIOS:
			why = "RustDesk on " + string(c.OS) + " has no remote terminal"
		case c.Version != "" && versionLess(c.Version, terminalSince):
			why = "RustDesk " + c.Version + " has no remote terminal (" + terminalSince + "+ has)"
		default:
			why = "the remote terminal is off or not available on the device"
		}
		c.set(CapTerminal, Unsupported, why)
		c.set(CapExitCode, Unsupported, why)
	}
	c.files()
	c.forward()
	if f.GetPortForwardMux() {
		c.set(CapForwardMux, Supported, "")
	} else if c.Of(CapForward) != Unsupported {
		c.set(CapForwardMux, Unsupported, "the device takes only the unencrypted legacy forwarding (RustDesk "+muxSince+"+ multiplexes)")
	} else {
		c.set(CapForwardMux, Unsupported, c.Why[CapForward])
	}
	return c
}

// GuessCapabilities is what a device can probably do, from its platform
// and version as an inventory (address book, panel) reports them; what
// only the device can tell is Unknown.
func GuessCapabilities(platform, version string) Capabilities {
	c := Capabilities{OS: ParseOS(platform), Platform: platform, Version: version}
	switch {
	case c.OS == OSAndroid || c.OS == OSIOS:
		why := "RustDesk on " + string(c.OS) + " has no remote terminal"
		c.set(CapTerminal, Unsupported, why)
		c.set(CapExitCode, Unsupported, why)
	case version != "" && versionLess(version, terminalSince):
		why := "RustDesk " + version + " has no remote terminal (" + terminalSince + "+ has)"
		c.set(CapTerminal, Unsupported, why)
		c.set(CapExitCode, Unsupported, why)
	default:
		why := "known after connecting (the terminal can be turned off on the device)"
		c.set(CapTerminal, Unknown, why)
		c.set(CapExitCode, Unknown, why)
	}
	c.files()
	c.forward()
	switch {
	case c.Of(CapForward) == Unsupported:
		c.set(CapForwardMux, Unsupported, c.Why[CapForward])
	case version != "" && versionLess(version, muxSince):
		c.set(CapForwardMux, Unsupported, "RustDesk "+version+" takes only the unencrypted legacy forwarding")
	default:
		c.set(CapForwardMux, Unknown, "known after connecting")
	}
	return c
}

func (c *Capabilities) files() {
	if c.OS == OSIOS {
		c.set(CapFiles, Unsupported, "RustDesk on iOS cannot be controlled")
		return
	}
	c.set(CapFiles, Supported, "")
}

func (c *Capabilities) forward() {
	switch c.OS {
	case OSIOS:
		c.set(CapForward, Unsupported, "RustDesk on iOS cannot be controlled")
	case OSAndroid:
		c.set(CapForward, Unknown, "not verified on Android yet")
	default:
		c.set(CapForward, Supported, "")
	}
}

// versionLess compares dotted versions numerically ("1.4.0" < "1.4.1";
// "1.10" > "1.9"); a suffix after a number ("1.4.1-beta") is ignored.
func versionLess(a, b string) bool { return CompareVersions(a, b) < 0 }

// CompareVersions returns -1, 0 or 1.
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
